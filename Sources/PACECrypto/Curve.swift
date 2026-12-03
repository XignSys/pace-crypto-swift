/// The elliptic curves of PACE with ECDH.
///
/// They are the standardized domain parameters with ID 8 to 18 of BSI TR-03110 Part 3, Table 4: the Brainpool curves
/// of RFC 5639 and the NIST curves of RFC 5114 (FIPS 186-4). All of them have cofactor 1.
public enum Curve: Sendable, Hashable, CaseIterable {
    /// NIST P-192 (secp192r1), RFC 5114 section 2.4; ID 8, deprecated by BSI TR-03110 Part 3.
    case nistP192

    /// brainpoolP192r1, RFC 5639 section 3.2; ID 9, deprecated by BSI TR-03110 Part 3.
    case brainpoolP192r1

    /// NIST P-224 (secp224r1), RFC 5114 section 2.5; ID 10.
    case nistP224

    /// brainpoolP224r1, RFC 5639 section 3.3; ID 11.
    case brainpoolP224r1

    /// NIST P-256 (secp256r1), RFC 5114 section 2.6; ID 12.
    case nistP256

    /// brainpoolP256r1, RFC 5639 section 3.4; ID 13.
    case brainpoolP256r1

    /// brainpoolP320r1, RFC 5639 section 3.5; ID 14.
    case brainpoolP320r1

    /// NIST P-384 (secp384r1), RFC 5114 section 2.7; ID 15.
    case nistP384

    /// brainpoolP384r1, RFC 5639 section 3.6; ID 16.
    case brainpoolP384r1

    /// brainpoolP512r1, RFC 5639 section 3.7; ID 17.
    case brainpoolP512r1

    /// NIST P-521 (secp521r1), RFC 5114 section 2.8; ID 18.
    case nistP521
}

/// The domain parameters `(p, a, b, G, n, h)` of a curve in short Weierstrass form, `y^2 = x^3 + ax + b (mod p)`.
///
/// Integers are unsigned and big-endian. The prime `p`, the order `n` and the cofactor `h` have no leading zero
/// bytes; the coefficients `a` and `b` have the length of `p`, leading zero bytes included (BSI TR-03111, section
/// 3.1.3); the generator `G` is a point in uncompressed encoding (BSI TR-03111, section 3.2.1).
public struct CurveParameters: Sendable, Hashable {
    /// The prime `p` of the field.
    public let prime: [UInt8]

    /// The coefficient `a`, with the length of ``prime``.
    public let a: [UInt8]

    /// The coefficient `b`, with the length of ``prime``.
    public let b: [UInt8]

    /// The generator `G`: `04`, then its x- and y-coordinate, each with the length of ``prime``.
    public let generator: [UInt8]

    /// The order `n` of the generator.
    public let order: [UInt8]

    /// The cofactor `h`.
    public let cofactor: [UInt8]

    /// Creates domain parameters from their encodings, without checking them.
    ///
    /// - Parameters:
    ///   - prime: The prime `p`, without leading zero bytes.
    ///   - a: The coefficient `a`, with the length of `prime`.
    ///   - b: The coefficient `b`, with the length of `prime`.
    ///   - generator: The generator `G` in uncompressed encoding.
    ///   - order: The order `n`, without leading zero bytes.
    ///   - cofactor: The cofactor `h`, without leading zero bytes.
    public init(prime: [UInt8], a: [UInt8], b: [UInt8], generator: [UInt8], order: [UInt8], cofactor: [UInt8]) {
        self.prime = prime
        self.a = a
        self.b = b
        self.generator = generator
        self.order = order
        self.cofactor = cofactor
    }

    /// The length in bytes of a field element: of `p`, `a`, `b`, a coordinate and the shared secret
    /// `FE2OS(x)` (BSI TR-03111, sections 3.1.3 and 4.3.1).
    public var fieldByteCount: Int {
        prime.count
    }

    /// The length in bytes of the order `n`: the longest secret scalar a multiplication accepts.
    public var orderByteCount: Int {
        order.count
    }
}
