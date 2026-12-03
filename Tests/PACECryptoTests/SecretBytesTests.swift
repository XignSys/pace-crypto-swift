import PACECrypto
import Testing

/// The buffer type for secret values.
@Suite("SecretBytes")
struct SecretBytesTests {
    @Test("a new buffer has the given number of zero bytes")
    func zeroed() {
        let buffer = SecretBytes(count: 5)

        #expect(buffer.count == 5)
        #expect(bytes(of: buffer) == [0, 0, 0, 0, 0])
    }

    @Test("an empty buffer has no bytes")
    func empty() {
        let buffer = SecretBytes(count: 0)

        #expect(buffer.count == 0)
        #expect(bytes(of: buffer).isEmpty)
    }

    @Test("copying keeps the source array")
    func copying() {
        let source: [UInt8] = [1, 2, 3]
        let buffer = SecretBytes(copying: source)

        #expect(bytes(of: buffer) == [1, 2, 3])
        #expect(source == [1, 2, 3])
    }

    @Test("taking over overwrites the source array with zero bytes")
    func takingOver() {
        var source: [UInt8] = [1, 2, 3]
        let buffer = SecretBytes(takingOver: &source)

        #expect(bytes(of: buffer) == [1, 2, 3])
        #expect(source == [0, 0, 0])
    }

    @Test("wipe overwrites every byte and keeps the count")
    func wipe() {
        var buffer = SecretBytes(copying: [9, 8, 7, 6])

        buffer.wipe()

        #expect(buffer.count == 4)
        #expect(bytes(of: buffer) == [0, 0, 0, 0])
    }

    @Test("bytes can be written")
    func mutableBytes() {
        var buffer = SecretBytes(count: 2)

        unsafe buffer.withUnsafeMutableBytes { memory in
            unsafe memory[1] = 0x42
        }

        #expect(bytes(of: buffer) == [0, 0x42])
    }

    @Test("prefix copies the first bytes")
    func prefix() {
        let buffer = SecretBytes(copying: [1, 2, 3, 4])

        #expect(bytes(of: buffer.prefix(2)) == [1, 2])
        #expect(bytes(of: buffer.prefix(0)).isEmpty)
        #expect(bytes(of: buffer.prefix(4)) == [1, 2, 3, 4])
        #expect(bytes(of: buffer) == [1, 2, 3, 4])
    }

    @Test("appending adds the suffix after the bytes")
    func appending() {
        let buffer = SecretBytes(copying: [1, 2])

        #expect(bytes(of: buffer.appending([0, 0, 0, 3])) == [1, 2, 0, 0, 0, 3])
        #expect(bytes(of: buffer.appending([])) == [1, 2])
        #expect(bytes(of: SecretBytes(count: 0).appending([7])) == [7])
    }

    /// A copy of the bytes, for the assertions of these tests only.
    private func bytes(of buffer: borrowing SecretBytes) -> [UInt8] {
        unsafe buffer.withUnsafeBytes { memory in
            unsafe Array(memory)
        }
    }
}
