/// The storage of a private scalar inside an implementation of ``CryptoProvider``.
///
/// An implementation keeps the scalar in an object of its own class, which overwrites the scalar when it is
/// deinitialized. Only the implementation that created the object reads it.
public protocol PrivateScalarStorage: AnyObject {}

/// The storage of a point inside an implementation of ``CryptoProvider``.
///
/// Points may be secret, such as the mapping point `H` of the PACE Generic Mapping, so an implementation overwrites
/// them when the object is deinitialized.
public protocol PointStorage: AnyObject {}

/// The storage of an AES key inside an implementation of ``CryptoProvider``, together with anything derived from it,
/// such as its key schedule; overwritten when the object is deinitialized.
public protocol AESKeyStorage: AnyObject {}

/// A secret scalar on a curve, such as a private key or the PACE nonce, held by the implementation that created it.
///
/// The scalar never leaves the implementation as bytes. The handle is noncopyable: it is borrowed for each
/// operation, and the scalar is overwritten when the last reference to its storage ends.
public struct PrivateScalar: ~Copyable {
    /// The curve the scalar belongs to.
    public let curve: Curve

    /// The implementation's storage; only the implementation that created it reads it.
    public let storage: any PrivateScalarStorage

    /// Creates a handle; called by implementations of ``CryptoProvider`` only.
    ///
    /// - Parameters:
    ///   - curve: The curve the scalar belongs to.
    ///   - storage: The implementation's storage of the scalar.
    public init(curve: Curve, storage: any PrivateScalarStorage) {
        self.curve = curve
        self.storage = storage
    }
}

/// A point on a curve other than the point at infinity, held by the implementation that created it.
///
/// The point is encoded only on request (``CryptoProvider/encode(_:)``), so that a secret point, such as the mapping
/// point `H` or the mapped generator of the PACE Generic Mapping, never needs to leave the implementation.
public struct ECPoint: ~Copyable {
    /// The curve the point lies on.
    public let curve: Curve

    /// The implementation's storage; only the implementation that created it reads it.
    public let storage: any PointStorage

    /// Creates a handle; called by implementations of ``CryptoProvider`` only.
    ///
    /// - Parameters:
    ///   - curve: The curve the point lies on.
    ///   - storage: The implementation's storage of the point.
    public init(curve: Curve, storage: any PointStorage) {
        self.curve = curve
        self.storage = storage
    }
}

/// An AES key of 128, 192 or 256 bits (FIPS 197), held by the implementation that created it, for AES-CBC, single
/// blocks and AES-CMAC.
public struct AESKey: ~Copyable {
    /// The block size of AES in bytes (FIPS 197): the length of an IV, of a single block and of a full CMAC.
    public static let blockByteCount = 16

    /// The key lengths of AES in bytes: 16, 24 and 32 (FIPS 197).
    public static let keyByteCounts: Set<Int> = [16, 24, 32]

    /// The length of the key in bytes: 16, 24 or 32.
    public let byteCount: Int

    /// The implementation's storage; only the implementation that created it reads it.
    public let storage: any AESKeyStorage

    /// Creates a handle; called by implementations of ``CryptoProvider`` only.
    ///
    /// - Parameters:
    ///   - byteCount: The length of the key in bytes.
    ///   - storage: The implementation's storage of the key.
    public init(byteCount: Int, storage: any AESKeyStorage) {
        self.byteCount = byteCount
        self.storage = storage
    }
}

/// The hash functions of the PACE key derivation (BSI TR-03110 Part 3, A.2.3) and of the MRZ password.
public enum HashAlgorithm: Sendable, Hashable, CaseIterable {
    /// SHA-1 (FIPS 180-4), 20 bytes.
    case sha1

    /// SHA-256 (FIPS 180-4), 32 bytes.
    case sha256

    /// The length of the hash in bytes.
    public var digestByteCount: Int {
        switch self {
        case .sha1:
            20
        case .sha256:
            32
        }
    }
}
