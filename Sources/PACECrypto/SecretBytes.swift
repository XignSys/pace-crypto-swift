import Darwin

/// A buffer for secret bytes, such as keys, nonces, shared secrets and encoded passwords, that is overwritten as
/// soon as it is no longer needed.
///
/// The buffer allocates its own memory and overwrites it with zero bytes in ``wipe()`` and when it is released, also
/// when a scope is left by a thrown error. It uses `memset_s`, which the compiler does not remove as a dead store.
///
/// The type is noncopyable: a value cannot be copied by accident, it can only be borrowed or moved, so there is one
/// copy of the secret bytes at any time. Noncopyable values cannot be converted to `Any`, so string interpolation,
/// `print`, `dump` and reflection cannot show the content. The bytes are reachable only inside the closures of
/// ``withUnsafeBytes(_:)`` and ``withUnsafeMutableBytes(_:)``; never copy them into an `Array` or `Data` that outlives
/// the closure.
///
/// A buffer is not `Sendable`: it has one owner, which may move it to another task.
@safe
public struct SecretBytes: ~Copyable {
    /// The start of the memory, at least one byte even for an empty buffer.
    private let base: UnsafeMutableRawPointer

    /// The number of bytes the memory was allocated with.
    private let capacity: Int

    /// The number of bytes in the buffer.
    public let count: Int

    /// Creates a buffer of `count` zero bytes.
    ///
    /// - Parameter count: The number of bytes; must not be negative.
    public init(count: Int) {
        precondition(count >= 0, "A buffer cannot have a negative number of bytes.")

        let capacity = Swift.max(count, 1)

        unsafe base = UnsafeMutableRawPointer.allocate(byteCount: capacity, alignment: 1)
        unsafe base.initializeMemory(as: UInt8.self, repeating: 0, count: capacity)
        self.capacity = capacity
        self.count = count
    }

    /// Creates a buffer with a copy of `bytes`.
    ///
    /// The array itself is not overwritten; use it for values that are not secret on their own, such as published
    /// test vectors, or use ``init(takingOver:)``.
    ///
    /// - Parameter bytes: The bytes to copy.
    public init(copying bytes: [UInt8]) {
        self.init(count: bytes.count)

        let base = unsafe self.base

        bytes.withUnsafeBytes { source in
            if let address = source.baseAddress {
                unsafe base.copyMemory(from: address, byteCount: source.count)
            }
        }
    }

    /// Creates a buffer with the bytes of `bytes` and overwrites `bytes` with zero bytes afterwards.
    ///
    /// The array keeps its count. Other copies of the array that share or shared its storage are not overwritten;
    /// pass an array that has no other copies.
    ///
    /// - Parameter bytes: The bytes to take over; overwritten with zero bytes.
    public init(takingOver bytes: inout [UInt8]) {
        self.init(copying: bytes)
        bytes.withUnsafeMutableBytes { memory in
            if let address = memory.baseAddress {
                _ = unsafe memset_s(address, memory.count, 0, memory.count)
            }
        }
    }

    deinit {
        _ = unsafe memset_s(base, capacity, 0, capacity)
        unsafe base.deallocate()
    }

    /// Overwrites every byte with zero.
    ///
    /// The count does not change.
    public mutating func wipe() {
        _ = unsafe memset_s(base, capacity, 0, capacity)
    }

    /// Calls `body` with the bytes of the buffer.
    ///
    /// - Parameter body: A closure that reads the bytes. The pointer is valid only during the call; do not store it
    ///   and do not copy the bytes into a value that outlives the call.
    /// - Returns: The result of `body`.
    /// - Throws: The error `body` throws.
    public func withUnsafeBytes<Result: ~Copyable, Failure: Error>(
        _ body: (UnsafeRawBufferPointer) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        try unsafe body(UnsafeRawBufferPointer(start: base, count: count))
    }

    /// Calls `body` with the bytes of the buffer for writing.
    ///
    /// - Parameter body: A closure that reads or writes the bytes. The pointer is valid only during the call; do not
    ///   store it.
    /// - Returns: The result of `body`.
    /// - Throws: The error `body` throws.
    public mutating func withUnsafeMutableBytes<Result: ~Copyable, Failure: Error>(
        _ body: (UnsafeMutableRawBufferPointer) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        try unsafe body(UnsafeMutableRawBufferPointer(start: base, count: count))
    }

    /// A new buffer with the first `length` bytes of this buffer.
    ///
    /// - Parameter length: The number of bytes; from zero to ``count``.
    /// - Returns: The new buffer.
    public func prefix(_ length: Int) -> SecretBytes {
        precondition(length >= 0 && length <= count, "The prefix must be within the buffer.")

        var result = SecretBytes(count: length)
        let base = unsafe self.base

        unsafe result.withUnsafeMutableBytes { target in
            if let address = target.baseAddress {
                unsafe address.copyMemory(from: base, byteCount: length)
            }
        }

        return result
    }

    /// A new buffer with the bytes of this buffer followed by `suffix`.
    ///
    /// - Parameter suffix: The bytes to append, for example a counter that is not secret.
    /// - Returns: The new buffer.
    public func appending(_ suffix: [UInt8]) -> SecretBytes {
        var result = SecretBytes(count: count + suffix.count)
        let base = unsafe self.base
        let count = self.count

        unsafe result.withUnsafeMutableBytes { target in
            guard let address = target.baseAddress else {
                return
            }

            unsafe address.copyMemory(from: base, byteCount: count)
            suffix.withUnsafeBytes { source in
                if let suffixAddress = source.baseAddress {
                    unsafe (address + count).copyMemory(from: suffixAddress, byteCount: source.count)
                }
            }
        }

        return result
    }
}
