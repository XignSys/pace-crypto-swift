import PACECrypto

/// Bytes from hexadecimal digits, upper or lower case, in one or more parts that are joined; for the published test
/// vectors of this module, which are constant.
func hex(_ parts: String...) -> [UInt8] {
    var bytes: [UInt8] = []
    var high: UInt8?

    for character in parts.joined().utf8 {
        let nibble: UInt8

        switch character {
        case UInt8(ascii: "0")...UInt8(ascii: "9"):
            nibble = character - UInt8(ascii: "0")
        case UInt8(ascii: "A")...UInt8(ascii: "F"):
            nibble = character - UInt8(ascii: "A") + 10
        case UInt8(ascii: "a")...UInt8(ascii: "f"):
            nibble = character - UInt8(ascii: "a") + 10
        default:
            preconditionFailure("A test vector contains a character that is not a hexadecimal digit.")
        }

        if let value = high {
            bytes.append(value << 4 | nibble)
            high = nil
        } else {
            high = nibble
        }
    }

    precondition(high == nil, "A test vector has an odd number of hexadecimal digits.")

    return bytes
}

/// Domain parameters as a document publishes them.
struct PublishedParameters: Sendable {
    /// The curve.
    let curve: Curve

    /// The document and section.
    let source: String

    /// The prime `p`.
    let prime: [UInt8]

    /// The coefficient `a`, with the length of `p`.
    let a: [UInt8]

    /// The coefficient `b`, with the length of `p`.
    let b: [UInt8]

    /// The generator `G`, uncompressed.
    let generator: [UInt8]

    /// The order `n`.
    let order: [UInt8]

    /// The cofactor `h`, or `nil` if the document states none.
    let cofactor: [UInt8]?
}

extension PublishedParameters {
    /// The length in bytes of a field element.
    var fieldByteCount: Int {
        prime.count
    }

    /// The length in bytes of the order `n`.
    var orderByteCount: Int {
        order.count
    }
}

extension CurveVectors {
    /// The published parameters of `curve`; the checks build their inputs from these, never from the values of the
    /// implementation under test.
    static func published(_ curve: Curve) -> PublishedParameters {
        guard let published = parameters.first(where: { $0.curve == curve }) else {
            preconditionFailure("The suite has no published parameters of a curve.")
        }

        return published
    }
}

/// A key agreement example: two key pairs and their shared secret.
struct KeyAgreement: Sendable {
    /// The curve.
    let curve: Curve

    /// The document and section.
    let source: String

    /// The private key of side A.
    let privateKeyA: [UInt8]

    /// The public key of side A, uncompressed.
    let publicKeyA: [UInt8]

    /// The private key of side B.
    let privateKeyB: [UInt8]

    /// The public key of side B, uncompressed.
    let publicKeyB: [UInt8]

    /// The shared secret, the x-coordinate of the shared point.
    let sharedSecret: [UInt8]
}

/// A failed expectation inside a check; ``ConformanceCheck/run(on:)`` adds the check's name.
struct ExpectationFailure: Error {
    /// What was expected and what happened, without secret values other than published test data.
    let reason: String
}

/// The expectations the checks use.
enum Expect {
    /// Fails unless `condition` holds.
    static func that(_ condition: Bool, _ what: @autoclosure () -> String) throws(ExpectationFailure) {
        if !condition {
            throw ExpectationFailure(reason: what())
        }
    }

    /// Fails unless `actual` equals `expected`.
    static func equal(_ actual: [UInt8], _ expected: [UInt8], _ what: String) throws(ExpectationFailure) {
        try that(actual == expected, "\(what) differs from the published value")
    }

    /// Fails unless the bytes of `actual` equal `expected`.
    static func equal(_ actual: borrowing SecretBytes, _ expected: [UInt8], _ what: String) throws(ExpectationFailure) {
        let same = unsafe actual.withUnsafeBytes { bytes in
            unsafe bytes.elementsEqual(expected)
        }

        try that(same, "\(what) differs from the published value")
    }

    /// Fails unless `a` and `b` have the same bytes.
    static func same(
        _ a: borrowing SecretBytes,
        _ b: borrowing SecretBytes,
        _ what: String
    ) throws(ExpectationFailure) {
        let equal = unsafe a.withUnsafeBytes { first in
            unsafe b.withUnsafeBytes { second in
                unsafe first.elementsEqual(second)
            }
        }

        try that(equal, "\(what) differ")
    }

    /// Fails unless `body` throws `expected`.
    static func refuses(
        _ expected: CryptoError,
        _ what: String,
        _ body: () throws(CryptoError) -> Void
    ) throws(ExpectationFailure) {
        do throws(CryptoError) {
            try body()
        } catch {
            try that(error == expected, "\(what) failed with \(error) instead of \(expected)")

            return
        }

        throw ExpectationFailure(reason: "\(what) was accepted instead of failing with \(expected)")
    }

    /// The point `encoded` on `curve`, decoded by `provider`.
    static func point(_ encoded: [UInt8], on curve: Curve, _ provider: any CryptoProvider) throws -> ECPoint {
        try provider.decodePoint(encoded, on: curve)
    }

    /// The scalar `bytes` on `curve`, created by `provider`.
    static func scalar(_ bytes: [UInt8], on curve: Curve, _ provider: any CryptoProvider) throws -> PrivateScalar {
        try provider.scalar(from: SecretBytes(copying: bytes), on: curve)
    }
}
