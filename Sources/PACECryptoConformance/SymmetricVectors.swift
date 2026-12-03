import PACECrypto

/// The hash examples of RFC 6234, section 8.5 (the test driver), whose input is whole bytes.
enum HashVectors {
    /// One example: an input repeated a number of times, and its hash.
    struct Example: Sendable {
        /// The number of the example in RFC 6234's test driver.
        let number: Int

        /// The input, repeated ``repeatCount`` times.
        let input: [UInt8]

        /// How often the input is repeated.
        let repeatCount: Int

        /// The SHA-1 hash.
        let sha1: [UInt8]

        /// The SHA-256 hash.
        let sha256: [UInt8]
    }

    /// The source of the examples.
    static let source = "RFC 6234, section 8.5"

    /// Examples 1 to 4, whose input is the same for SHA-1 and SHA-256.
    ///
    /// Example 6 uses another single byte for each function and is listed separately. Examples 5, 7 and 9 have
    /// inputs that are not whole bytes; examples 8 and 10 are not used.
    static let examples: [Example] = [
        Example(
            number: 1,
            input: Array("abc".utf8),
            repeatCount: 1,
            sha1: hex("A9993E364706816ABA3E25717850C26C9CD0D89D"),
            sha256: hex("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
        ),
        Example(
            number: 2,
            input: Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8),
            repeatCount: 1,
            sha1: hex("84983E441C3BD26EBAAE4AA1F95129E5E54670F1"),
            sha256: hex("248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1")
        ),
        Example(
            number: 3,
            input: Array("a".utf8),
            repeatCount: 1_000_000,
            sha1: hex("34AA973CD4C4DAA4F61EEB2BDBAD27316534016F"),
            sha256: hex("CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0")
        ),
        Example(
            number: 4,
            input: Array("0123456701234567012345670123456701234567012345670123456701234567".utf8),
            repeatCount: 10,
            sha1: hex("DEA356A2CDDD90C7A7ECEDC5EBB563934F460452"),
            sha256: hex("594847328451BDFA85056225462CC1D867D877FB388DF0CE35F25AB5562BFBB5")
        )
    ]

    /// Example 6 for SHA-1: the single byte `5E`.
    static let sha1SingleByte = (input: hex("5E"), hash: hex("5E6F80A34A9798CAFC6A5DB96CC57BA4C4DB59C2"))

    /// Example 6 for SHA-256: the single byte `19`.
    static let sha256SingleByte = (
        input: hex("19"),
        hash: hex("68AA2E2EE5DFF96E3355E6C7EE373E3D6A4E17F75F9518D843709C0C9BC3E3D4")
    )
}

/// The AES examples of NIST SP 800-38A, Appendix F.1 (ECB, used for single blocks) and F.2 (CBC).
enum AESVectors {
    /// The examples for one key length.
    struct Example: Sendable {
        /// The sections the values come from.
        let source: String

        /// The key.
        let key: [UInt8]

        /// The ECB ciphertext of each plaintext block: single-block encryptions.
        let ecb: [[UInt8]]

        /// The CBC ciphertext of the four plaintext blocks with ``iv``.
        let cbc: [UInt8]
    }

    /// The four plaintext blocks, the same in every example.
    static let plaintext: [[UInt8]] = [
        hex("6bc1bee22e409f96e93d7e117393172a"),
        hex("ae2d8a571e03ac9c9eb76fac45af8e51"),
        hex("30c81c46a35ce411e5fbc1191a0a52ef"),
        hex("f69f2445df4f9b17ad2b417be66c3710")
    ]

    /// The IV of the CBC examples.
    static let iv = hex("000102030405060708090a0b0c0d0e0f")

    /// The examples for AES-128, AES-192 and AES-256.
    static let examples: [Example] = [
        Example(
            source: "NIST SP 800-38A, F.1.1, F.1.2, F.2.1, F.2.2",
            key: hex("2b7e151628aed2a6abf7158809cf4f3c"),
            ecb: [
                hex("3ad77bb40d7a3660a89ecaf32466ef97"),
                hex("f5d3d58503b9699de785895a96fdbaaf"),
                hex("43b1cd7f598ece23881b00e3ed030688"),
                hex("7b0c785e27e8ad3f8223207104725dd4")
            ],
            cbc: hex(
                "7649abac8119b246cee98e9b12e9197d",
                "5086cb9b507219ee95db113a917678b2",
                "73bed6b8e3c1743b7116e69e22229516",
                "3ff1caa1681fac09120eca307586e1a7"
            )
        ),
        Example(
            source: "NIST SP 800-38A, F.1.3, F.1.4, F.2.3, F.2.4",
            key: hex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
            ecb: [
                hex("bd334f1d6e45f25ff712a214571fa5cc"),
                hex("974104846d0ad3ad7734ecb3ecee4eef"),
                hex("ef7afd2270e2e60adce0ba2face6444e"),
                hex("9a4b41ba738d6c72fb16691603c18e0e")
            ],
            cbc: hex(
                "4f021db243bc633d7178183a9fa071e8",
                "b4d9ada9ad7dedf4e5e738763f69145a",
                "571b242012fb7ae07fa9baac3df102e0",
                "08b0e27988598881d920a9e64f5615cd"
            )
        ),
        Example(
            source: "NIST SP 800-38A, F.1.5, F.1.6, F.2.5, F.2.6",
            key: hex("603deb1015ca71be2b73aef0857d7781", "1f352c073b6108d72d9810a30914dff4"),
            ecb: [
                hex("f3eed1bdb5d2a03c064b5a7e3db181f8"),
                hex("591ccb10d410ed26dc5ba74a31362870"),
                hex("b6ed21b99ca6f4f9f153e7b1beafed1d"),
                hex("23304b7a39f9f3ff067d8d8f9e24ecc7")
            ],
            cbc: hex(
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
                "9cfc4e967edb808d679f777bc6702c7d",
                "39f23369a9d9bacfa530e26304231461",
                "b2eb05e2c39be9fcda6c19078c6a9d1b"
            )
        )
    ]
}

/// The AES-CMAC examples of RFC 4493, section 4 (AES-128), and NIST's CMAC example values for AES-192 and AES-256.
enum CMACVectors {
    /// The source of the examples.
    static let source = "RFC 4493, section 4"

    /// The key of every example.
    static let key = hex("2b7e151628aed2a6abf7158809cf4f3c")

    /// The message of example 4; examples 1 to 3 use its first 0, 16 and 40 bytes.
    static let message = hex(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710"
    )

    /// The examples: the length of the message and its MAC.
    static let examples: [(length: Int, mac: [UInt8])] = [
        (0, hex("bb1d6929e95937287fa37d129b756746")),
        (16, hex("070a16b46b4d4144f79bdd9dd04a287c")),
        (40, hex("dfa66747de9ae63030ca32611497c827")),
        (64, hex("51f0bebf7e3b9d92fc49741779363cfe"))
    ]

    /// The examples for one longer key: the length of the message and its MAC.
    struct LongerKeyExamples: Sendable {
        /// The name of the cipher, `AES-192` or `AES-256`.
        let cipher: String

        /// The key.
        let key: [UInt8]

        /// The examples: the length of the message and its MAC.
        let examples: [(length: Int, mac: [UInt8])]
    }

    /// The source of the AES-192 and AES-256 examples.
    ///
    /// NIST SP 800-38B (2016 update) moved its examples out of Appendix D to these example values.
    static let longerKeySource = "NIST CMAC example values (AES_CMAC.pdf), CMAC-AES192 and CMAC-AES256"

    /// The examples for AES-192 and AES-256; they use the first 0, 16, 20 and 64 bytes of ``message``.
    static let longerKeys: [LongerKeyExamples] = [
        LongerKeyExamples(
            cipher: "AES-192",
            key: hex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
            examples: [
                (0, hex("d17ddf46adaacde531cac483de7a9367")),
                (16, hex("9e99a7bf31e710900662f65e617c5184")),
                (20, hex("3d75c194ed96070444a9fa7ec740ecf8")),
                (64, hex("a1d5df0eed790f794d77589659f39a11"))
            ]
        ),
        LongerKeyExamples(
            cipher: "AES-256",
            key: hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
            examples: [
                (0, hex("028962f61b7bf89efc6b551f4667d983")),
                (16, hex("28a7023f452e8f82bd4bf28d8c37c35c")),
                (20, hex("156727dc0878944a023c1fe03bad6d93")),
                (64, hex("e1992190549f6ed5696a2c056c315410"))
            ]
        )
    ]
}
