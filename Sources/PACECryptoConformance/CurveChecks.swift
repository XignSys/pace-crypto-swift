import PACECrypto

extension ConformanceCheck {
    /// The domain parameters against RFC 5639 and RFC 5114, the key agreement examples of RFC 7027 and RFC 5114, and
    /// relations that hold on every curve.
    static let curveChecks: [ConformanceCheck] = {
        var checks: [ConformanceCheck] = []

        for vectors in CurveVectors.parameters {
            checks.append(
                ConformanceCheck("parameters of \(vectors.curve)", source: vectors.source) { provider in
                    let parameters = provider.parameters(of: vectors.curve)

                    try Expect.equal(parameters.prime, vectors.prime, "p")
                    try Expect.equal(parameters.a, vectors.a, "a")
                    try Expect.equal(parameters.b, vectors.b, "b")
                    try Expect.equal(parameters.generator, vectors.generator, "G")
                    try Expect.equal(parameters.order, vectors.order, "n")
                    if let cofactor = vectors.cofactor {
                        try Expect.equal(parameters.cofactor, cofactor, "h")
                    }

                    try Expect.equal(try provider.encode(provider.generator(of: vectors.curve)), vectors.generator, "G")
                }
            )
        }

        for vectors in CurveVectors.keyAgreements {
            checks.append(
                ConformanceCheck("key agreement on \(vectors.curve)", source: vectors.source) { provider in
                    let curve = vectors.curve
                    let a = try Expect.scalar(vectors.privateKeyA, on: curve, provider)
                    let b = try Expect.scalar(vectors.privateKeyB, on: curve, provider)
                    let generator = try provider.generator(of: curve)

                    try Expect.equal(
                        try provider.encode(provider.multiply(generator, by: a)),
                        vectors.publicKeyA,
                        "[dA]G"
                    )
                    try Expect.equal(
                        try provider.encode(provider.multiply(generator, by: b)),
                        vectors.publicKeyB,
                        "[dB]G"
                    )

                    let publicKeyA = try Expect.point(vectors.publicKeyA, on: curve, provider)
                    let publicKeyB = try Expect.point(vectors.publicKeyB, on: curve, provider)

                    try Expect.equal(try provider.encode(publicKeyA), vectors.publicKeyA, "the decoded and encoded QA")
                    try Expect.equal(try provider.sharedSecret(a, publicKeyB), vectors.sharedSecret, "Z of A")
                    try Expect.equal(try provider.sharedSecret(b, publicKeyA), vectors.sharedSecret, "Z of B")
                }
            )
        }

        for curve in Curve.allCases {
            checks.append(
                ConformanceCheck(
                    "group relations on \(curve)",
                    source: "BSI TR-03111, sections 2.3 and 4.3.1"
                ) { provider in
                    let parameters = CurveVectors.published(curve)
                    let generator = try provider.generator(of: curve)
                    let one = try Expect.scalar([1], on: curve, provider)
                    let two = try Expect.scalar([2], on: curve, provider)
                    let order = try Expect.scalar(parameters.order, on: curve, provider)
                    let orderMinusOne = try Expect.scalar(decremented(parameters.order), on: curve, provider)
                    let orderPlusOne = try Expect.scalar(incremented(parameters.order), on: curve, provider)
                    let encodedG = try provider.encode(generator)

                    try Expect.equal(try provider.encode(provider.multiply(generator, by: one)), encodedG, "[1]G")
                    try Expect.equal(
                        try provider.encode(provider.add(generator, generator)),
                        try provider.encode(provider.multiply(generator, by: two)),
                        "G + G and [2]G"
                    )
                    try Expect.equal(
                        try provider.encode(provider.multiply(generator, by: orderPlusOne)),
                        encodedG,
                        "[n + 1]G"
                    )
                    try Expect.refuses(.pointAtInfinity, "[n]G") { () throws(CryptoError) in
                        _ = try provider.multiply(generator, by: order)
                    }
                    try Expect.refuses(.pointAtInfinity, "the shared secret of [n]G") { () throws(CryptoError) in
                        _ = try provider.sharedSecret(order, generator)
                    }

                    let minusG = try provider.multiply(generator, by: orderMinusOne)

                    try Expect.refuses(.pointAtInfinity, "[n - 1]G + G") { () throws(CryptoError) in
                        _ = try provider.add(minusG, generator)
                    }
                }
            )
            checks.append(
                ConformanceCheck(
                    "random key agreement on \(curve)",
                    source: "BSI TR-03111, sections 4.1.3 and 4.3.1"
                ) { provider in
                    let generator = try provider.generator(of: curve)
                    let a = try provider.randomScalar(on: curve)
                    let b = try provider.randomScalar(on: curve)
                    let publicKeyA = try provider.multiply(generator, by: a)
                    let publicKeyB = try provider.multiply(generator, by: b)

                    try Expect.that(
                        try provider.encode(publicKeyA) != provider.encode(publicKeyB),
                        "two random scalars give different public keys"
                    )
                    try Expect.same(
                        try provider.sharedSecret(a, publicKeyB),
                        try provider.sharedSecret(b, publicKeyA),
                        "the shared secrets of both sides"
                    )
                }
            )
        }

        return checks
    }()

    /// The rules for decoding points and creating scalars, mixed curves and foreign handles.
    static let pointChecks: [ConformanceCheck] = {
        var checks: [ConformanceCheck] = []

        for curve in Curve.allCases {
            checks.append(
                ConformanceCheck("point decoding on \(curve)", source: "BSI TR-03111, section 3.2.1") { provider in
                    let parameters = CurveVectors.published(curve)
                    let generator = parameters.generator
                    let length = parameters.fieldByteCount
                    let xCoordinate = Array(generator[1...length])
                    let yCoordinate = Array(generator[(length + 1)...])
                    var offCurve = generator
                    let invalid: [(String, [UInt8])]

                    offCurve[offCurve.count - 1] ^= 1
                    invalid = [
                        ("an empty encoding", []),
                        ("the point at infinity 00", [0x00]),
                        ("the first byte alone", [0x04]),
                        ("a compressed point 02", [0x02] + xCoordinate),
                        ("a compressed point 03", [0x03] + xCoordinate),
                        ("the first byte 06", [0x06] + xCoordinate + yCoordinate),
                        ("one byte too short", Array(generator.dropLast())),
                        ("one byte too long", generator + [0x00]),
                        ("x = p", [0x04] + parameters.prime + yCoordinate),
                        ("y = p", [0x04] + xCoordinate + parameters.prime),
                        ("a point off the curve", offCurve)
                    ]

                    try Expect.equal(try provider.encode(Expect.point(generator, on: curve, provider)), generator, "G")
                    for (what, encoded) in invalid {
                        try Expect.refuses(.invalidPoint, what) { () throws(CryptoError) in
                            _ = try provider.decodePoint(encoded, on: curve)
                        }
                    }
                }
            )
            checks.append(
                ConformanceCheck("scalar lengths on \(curve)", source: "the interface") { provider in
                    let parameters = CurveVectors.published(curve)
                    let generator = try provider.generator(of: curve)
                    let padded = [UInt8](repeating: 0, count: parameters.orderByteCount - 1) + [1]

                    try Expect.refuses(.invalidLength, "an empty scalar") { () throws(CryptoError) in
                        _ = try provider.scalar(from: SecretBytes(count: 0), on: curve)
                    }
                    try Expect.refuses(.scalarTooLong, "a scalar longer than n") { () throws(CryptoError) in
                        _ = try provider.scalar(from: SecretBytes(count: parameters.orderByteCount + 1), on: curve)
                    }
                    try Expect.equal(
                        try provider.encode(
                            provider.multiply(generator, by: Expect.scalar(padded, on: curve, provider))
                        ),
                        parameters.generator,
                        "[1]G with leading zero bytes"
                    )
                }
            )
        }

        checks.append(
            ConformanceCheck("scalar bit length on \(Curve.nistP521)", source: "the interface") { provider in
                let curve = Curve.nistP521
                let generator = try provider.generator(of: curve)
                let restCount = CurveVectors.published(curve).orderByteCount - 1

                // n has 521 bits and 66 bytes, so the byte limit alone would allow up to 528 bits.
                for first: UInt8 in [0x02, 0x80, 0xFF] {
                    let tooManyBits = [first] + [UInt8](repeating: 0, count: restCount)

                    try Expect.refuses(.scalarTooLong, "a scalar of more bits than n") { () throws(CryptoError) in
                        _ = try provider.scalar(from: SecretBytes(copying: tooManyBits), on: curve)
                    }
                }
                for rest: UInt8 in [0x00, 0xFF] {
                    let scalar = [0x01] + [UInt8](repeating: rest, count: restCount)

                    _ = try provider.encode(
                        provider.multiply(generator, by: Expect.scalar(scalar, on: curve, provider))
                    )
                }
            }
        )
        checks.append(
            ConformanceCheck("operands of different curves", source: "the interface") { provider in
                let generator = try provider.generator(of: .brainpoolP256r1)
                let other = try provider.generator(of: .nistP256)
                let scalar = try Expect.scalar([1], on: .nistP256, provider)

                try Expect.refuses(.curveMismatch, "a scalar of another curve") { () throws(CryptoError) in
                    _ = try provider.multiply(generator, by: scalar)
                }
                try Expect.refuses(.curveMismatch, "a shared secret with another curve") { () throws(CryptoError) in
                    _ = try provider.sharedSecret(scalar, generator)
                }
                try Expect.refuses(.curveMismatch, "points of different curves") { () throws(CryptoError) in
                    _ = try provider.add(generator, other)
                }
            }
        )
        checks.append(
            ConformanceCheck("handles of another implementation", source: "the interface") { provider in
                let generator = try provider.generator(of: .brainpoolP256r1)
                let scalar = try Expect.scalar([1], on: .brainpoolP256r1, provider)
                let foreignScalar = PrivateScalar(curve: .brainpoolP256r1, storage: ForeignStorage())
                let foreignPoint = ECPoint(curve: .brainpoolP256r1, storage: ForeignStorage())
                let foreignKey = AESKey(byteCount: AESKey.blockByteCount, storage: ForeignStorage())

                try Expect.refuses(.foreignHandle, "a foreign scalar") { () throws(CryptoError) in
                    _ = try provider.multiply(generator, by: foreignScalar)
                }
                try Expect.refuses(.foreignHandle, "a foreign point") { () throws(CryptoError) in
                    _ = try provider.multiply(foreignPoint, by: scalar)
                }
                try Expect.refuses(.foreignHandle, "a foreign point") { () throws(CryptoError) in
                    _ = try provider.encode(foreignPoint)
                }
                try Expect.refuses(.foreignHandle, "a foreign key") { () throws(CryptoError) in
                    _ = try provider.encryptBlock(AESVectors.plaintext[0], key: foreignKey)
                }
                try Expect.refuses(.foreignHandle, "a foreign key") { () throws(CryptoError) in
                    _ = try provider.cmac([], key: foreignKey)
                }
            }
        )

        return checks
    }()

    /// The steps of PACE that the interface computes, recomputed from the published inputs of ICAO Doc 9303 Part 11:
    /// the Generic Mapping and the key agreement (BSI TR-03110 Part 3, A.3.4.1), and with Chip Authentication Mapping
    /// the check `PK_Map,IC = KA(CA_IC, PK_IC)` (ICAO Doc 9303 Part 11, section 4.4.3.5.2).
    static let paceChecks: [ConformanceCheck] = {
        var checks: [ConformanceCheck] = []

        for example in [PACEVectors.genericMapping, PACEVectors.chipAuthenticationMapping] {
            checks.append(
                ConformanceCheck("Generic Mapping and key agreement", source: example.source) { provider in
                    let curve = Curve.brainpoolP256r1
                    let generator = try provider.generator(of: curve)
                    let mappingKey = try Expect.scalar(example.terminalMappingPrivateKey, on: curve, provider)
                    let chipMappingKey = try Expect.point(example.chipMappingPublicKey, on: curve, provider)
                    let nonce = try Expect.scalar(example.nonce, on: curve, provider)

                    try Expect.equal(
                        try provider.encode(provider.multiply(generator, by: mappingKey)),
                        example.terminalMappingPublicKey,
                        "the terminal's mapping public key"
                    )

                    let mappingPoint = try provider.multiply(chipMappingKey, by: mappingKey)
                    let mappedGenerator = try provider.add(provider.multiply(generator, by: nonce), mappingPoint)

                    try Expect.equal(try provider.encode(mappingPoint), example.mappingPoint, "H")
                    try Expect.equal(try provider.encode(mappedGenerator), example.mappedGenerator, "[s]G + H")

                    let terminalKey = try Expect.scalar(example.terminalPrivateKey, on: curve, provider)
                    let chipKey = try Expect.point(example.chipPublicKey, on: curve, provider)

                    try Expect.equal(
                        try provider.encode(provider.multiply(mappedGenerator, by: terminalKey)),
                        example.terminalPublicKey,
                        "the terminal's public key on the mapped generator"
                    )
                    try Expect.equal(try provider.sharedSecret(terminalKey, chipKey), example.sharedSecret, "K")
                }
            )
        }

        checks.append(
            ConformanceCheck(
                "Chip Authentication Mapping key agreement",
                source: PACEVectors.chipAuthenticationMapping.source
            ) { provider in
                let vectors = PACEVectors.chipAuthentication
                let caData = try Expect.scalar(vectors.data, on: .brainpoolP256r1, provider)
                let chipKey = try Expect.point(vectors.chipPublicKey, on: .brainpoolP256r1, provider)

                try Expect.equal(
                    try provider.encode(provider.multiply(chipKey, by: caData)),
                    PACEVectors.chipAuthenticationMapping.chipMappingPublicKey,
                    "KA(CA_IC, PK_IC)"
                )
            }
        )

        return checks
    }()
}

/// The storage of handles that no implementation created, for the check of foreign handles.
final class ForeignStorage: PrivateScalarStorage, PointStorage, AESKeyStorage {}

/// `value + 1` for a big-endian unsigned integer; one byte longer if it overflows.
func incremented(_ value: [UInt8]) -> [UInt8] {
    var result = value

    for index in result.indices.reversed() {
        if result[index] == 0xFF {
            result[index] = 0
        } else {
            result[index] += 1

            return result
        }
    }

    return [1] + result
}

/// `value - 1` for a big-endian unsigned integer greater than zero, with the same length.
func decremented(_ value: [UInt8]) -> [UInt8] {
    var result = value

    for index in result.indices.reversed() {
        if result[index] == 0 {
            result[index] = 0xFF
        } else {
            result[index] -= 1

            return result
        }
    }

    preconditionFailure("Zero cannot be decremented.")
}
