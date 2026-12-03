import PACECrypto

extension ConformanceCheck {
    /// SHA-1 and SHA-256 against RFC 6234, and the hashes of the ICAO examples (the MRZ password and the key
    /// derivation `H(K || c)` of BSI TR-03110 Part 3, A.2.3).
    static let hashChecks: [ConformanceCheck] = {
        var checks: [ConformanceCheck] = []

        for example in HashVectors.examples {
            for (algorithm, expected) in [(HashAlgorithm.sha1, example.sha1), (.sha256, example.sha256)] {
                checks.append(
                    ConformanceCheck(
                        "\(algorithm) of example \(example.number)",
                        source: HashVectors.source
                    ) { provider in
                        let input = SecretBytes(
                            copying: Array([[UInt8]](repeating: example.input, count: example.repeatCount).joined())
                        )

                        try Expect.equal(try provider.hash(algorithm, of: input), expected, "the hash")
                    }
                )
            }
        }

        let singleBytes = [
            (HashAlgorithm.sha1, HashVectors.sha1SingleByte),
            (.sha256, HashVectors.sha256SingleByte)
        ]

        for (algorithm, example) in singleBytes {
            checks.append(
                ConformanceCheck("\(algorithm) of example 6", source: HashVectors.source) { provider in
                    let input = SecretBytes(copying: example.input)

                    try Expect.equal(try provider.hash(algorithm, of: input), example.hash, "the hash")
                    try Expect.equal(input, example.input, "the input after hashing")
                }
            )
        }

        for example in [PACEVectors.genericMapping, PACEVectors.chipAuthenticationMapping] {
            checks.append(
                ConformanceCheck("SHA-1 of the MRZ and the key derivation", source: example.source) { provider in
                    let mrz = SecretBytes(copying: example.mrz)
                    let mrzHash = try provider.hash(.sha1, of: mrz)

                    try Expect.equal(mrzHash, example.mrzHash, "K = SHA-1(MRZ information)")

                    let keyLength = AESKey.keyByteCounts.min() ?? 0

                    try Expect.equal(
                        try provider.hash(.sha1, of: mrzHash.appending(counter(3))).prefix(keyLength),
                        example.passwordKey,
                        "K_pi"
                    )
                    for (value, key, name) in [(1, example.encryptionKey, "K_Enc"), (2, example.macKey, "K_MAC")] {
                        let input = SecretBytes(copying: example.sharedSecret).appending(counter(UInt32(value)))

                        try Expect.equal(try provider.hash(.sha1, of: input).prefix(keyLength), key, name)
                    }
                }
            )
        }

        return checks
    }()

    /// AES single blocks and AES-CBC against NIST SP 800-38A, the nonce and Chip Authentication decryptions of the
    /// ICAO examples, and the length rules of the interface.
    static let aesChecks: [ConformanceCheck] = {
        var checks: [ConformanceCheck] = []

        for example in AESVectors.examples {
            let bits = example.key.count * 8

            checks.append(
                ConformanceCheck("AES-\(bits) single blocks", source: example.source) { provider in
                    let key = try provider.aesKey(SecretBytes(copying: example.key))

                    try Expect.that(key.byteCount == example.key.count, "the key length")
                    for (block, expected) in zip(AESVectors.plaintext, example.ecb) {
                        try Expect.equal(try provider.encryptBlock(block, key: key), expected, "the encrypted block")
                    }
                }
            )
            checks.append(
                ConformanceCheck("AES-\(bits)-CBC", source: example.source) { provider in
                    let key = try provider.aesKey(SecretBytes(copying: example.key))
                    let plaintext = Array(AESVectors.plaintext.joined())

                    try Expect.equal(
                        try provider.encryptCBC(plaintext, iv: AESVectors.iv, key: key),
                        example.cbc,
                        "the ciphertext"
                    )
                    try Expect.equal(
                        try provider.decryptCBC(example.cbc, iv: AESVectors.iv, key: key),
                        plaintext,
                        "the plaintext"
                    )
                    try Expect.equal(try provider.encryptCBC([], iv: AESVectors.iv, key: key), [], "empty data")
                    try Expect.equal(try provider.decryptCBC([], iv: AESVectors.iv, key: key), [], "empty data")
                }
            )
        }

        for example in [PACEVectors.genericMapping, PACEVectors.chipAuthenticationMapping] {
            checks.append(
                ConformanceCheck("AES-128-CBC decryption of the nonce", source: example.source) { provider in
                    let key = try provider.aesKey(SecretBytes(copying: example.passwordKey))
                    let iv = [UInt8](repeating: 0, count: AESKey.blockByteCount)

                    try Expect.equal(
                        try provider.decryptCBC(example.encryptedNonce, iv: iv, key: key),
                        example.nonce,
                        "s"
                    )
                }
            )
        }

        checks.append(
            ConformanceCheck(
                "AES-128 IV and decryption of the Chip Authentication Data",
                source: PACEVectors.chipAuthenticationMapping.source
            ) { provider in
                let vectors = PACEVectors.chipAuthentication
                let key = try provider.aesKey(SecretBytes(copying: PACEVectors.chipAuthenticationMapping.encryptionKey))
                let minusOne = [UInt8](repeating: 0xFF, count: AESKey.blockByteCount)

                try Expect.equal(try provider.encryptBlock(minusOne, key: key), vectors.iv, "E(K_Enc, -1)")
                try Expect.equal(
                    try provider.decryptCBC(vectors.encryptedData, iv: vectors.iv, key: key).prefix(vectors.data.count),
                    vectors.data,
                    "CA_IC"
                )
            }
        )

        checks.append(
            ConformanceCheck("AES length rules", source: "FIPS 197; NIST SP 800-38A, section 6.2") { provider in
                for length in [0, 15, 17, 23, 25, 31, 33] {
                    try Expect.refuses(.invalidLength, "an AES key of \(length) bytes") { () throws(CryptoError) in
                        let bytes = SecretBytes(count: length)

                        _ = try provider.aesKey(bytes)
                    }
                }

                let key = try provider.aesKey(SecretBytes(copying: AESVectors.examples[0].key))
                let block = AESVectors.plaintext[0]

                for length in [0, 15, 17] {
                    let bytes = [UInt8](repeating: 0, count: length)

                    try Expect.refuses(.invalidLength, "an IV of \(length) bytes") { () throws(CryptoError) in
                        _ = try provider.encryptCBC(block, iv: bytes, key: key)
                    }
                    try Expect.refuses(.invalidLength, "an IV of \(length) bytes") { () throws(CryptoError) in
                        _ = try provider.decryptCBC(block, iv: bytes, key: key)
                    }
                    try Expect.refuses(.invalidLength, "a single block of \(length) bytes") { () throws(CryptoError) in
                        _ = try provider.encryptBlock(bytes, key: key)
                    }
                }

                for length in [1, 15, 17, 31] {
                    let data = [UInt8](repeating: 0, count: length)

                    try Expect.refuses(.invalidLength, "CBC data of \(length) bytes") { () throws(CryptoError) in
                        _ = try provider.encryptCBC(data, iv: AESVectors.iv, key: key)
                    }
                    try Expect.refuses(.invalidLength, "CBC data of \(length) bytes") { () throws(CryptoError) in
                        _ = try provider.decryptCBC(data, iv: AESVectors.iv, key: key)
                    }
                }
            }
        )

        return checks
    }()

    /// AES-CMAC against RFC 4493 (AES-128), NIST's CMAC example values (AES-192 and AES-256) and the authentication
    /// tokens of ICAO Doc 9303 Part 11, Appendix G.1.
    static let cmacChecks: [ConformanceCheck] = {
        var checks: [ConformanceCheck] = []

        for example in CMACVectors.examples {
            checks.append(
                ConformanceCheck("AES-128-CMAC of \(example.length) bytes", source: CMACVectors.source) { provider in
                    let key = try provider.aesKey(SecretBytes(copying: CMACVectors.key))
                    let message = Array(CMACVectors.message.prefix(example.length))

                    try Expect.equal(try provider.cmac(message, key: key), example.mac, "the MAC")
                }
            )
        }

        for keyExamples in CMACVectors.longerKeys {
            for example in keyExamples.examples {
                checks.append(
                    ConformanceCheck(
                        "\(keyExamples.cipher)-CMAC of \(example.length) bytes",
                        source: CMACVectors.longerKeySource
                    ) { provider in
                        let key = try provider.aesKey(SecretBytes(copying: keyExamples.key))
                        let message = Array(CMACVectors.message.prefix(example.length))

                        try Expect.equal(try provider.cmac(message, key: key), example.mac, "the MAC")
                    }
                )
            }
        }

        checks.append(
            ConformanceCheck(
                "AES-128-CMAC of the authentication tokens",
                source: PACEVectors.genericMapping.source
            ) { provider in
                let key = try provider.aesKey(SecretBytes(copying: PACEVectors.genericMapping.macKey))

                for (input, token) in PACEVectors.genericMappingTokens {
                    try Expect.equal(Array(try provider.cmac(input, key: key).prefix(token.count)), token, "the token")
                }
            }
        )

        return checks
    }()

    /// Constant-time comparison: equal values, different values, different lengths.
    static let comparisonChecks: [ConformanceCheck] = [
        ConformanceCheck("constant-time comparison", source: "the interface") { provider in
            let mac = CMACVectors.examples[0].mac
            var changed = mac

            changed[changed.count - 1] ^= 1
            try Expect.that(provider.constantTimeEquals(mac, mac), "equal values compare as equal")
            try Expect.that(provider.constantTimeEquals([], []), "two empty values compare as equal")
            try Expect.that(!provider.constantTimeEquals(mac, changed), "different values compare as different")
            try Expect.that(!provider.constantTimeEquals(mac, Array(mac.dropLast())), "a prefix compares as different")
            try Expect.that(!provider.constantTimeEquals([], mac), "an empty value compares as different")
        }
    ]
}

/// The counter `c` of the key derivation as a 32-bit big-endian integer (BSI TR-03110 Part 3, A.2.3).
func counter(_ value: UInt32) -> [UInt8] {
    [24, 16, 8, 0].map { shift in UInt8(truncatingIfNeeded: value >> shift) }
}
