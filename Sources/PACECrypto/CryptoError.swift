/// Why a cryptographic operation was refused or failed.
///
/// The cases name the rule an input breaks, never the input itself.
public enum CryptoError: Error, Sendable, Hashable {
    /// An input has a length the operation does not accept: an AES key that is not 16, 24 or 32 bytes, an IV or
    /// block that is not 16 bytes, CBC data that is not whole blocks, or an empty scalar.
    case invalidLength

    /// A point encoding is not a point on the curve: not the uncompressed encoding, the wrong length, a coordinate
    /// that is not a field element, or a point that does not satisfy the curve equation (BSI TR-03111, section 3.2.1).
    case invalidPoint

    /// The result of a point operation is the point at infinity, which has no uncompressed encoding.
    case pointAtInfinity

    /// A scalar is longer than the order `n` of the curve: it has more bytes, or its value has more bits.
    case scalarTooLong

    /// The operands of a point operation belong to different curves.
    case curveMismatch

    /// A handle was created by another implementation of the interface.
    case foreignHandle

    /// The implementation failed for a reason of its own, for example when it could not allocate memory.
    case implementationFailure
}
