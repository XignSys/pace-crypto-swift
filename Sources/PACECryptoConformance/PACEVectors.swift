import PACECrypto

/// The values of the PACE examples of ICAO Doc 9303 Part 11 that exercise the primitives: Appendix G.1 (Generic
/// Mapping) and Appendix I.1 (Chip Authentication Mapping), both ECDH on brainpoolP256r1 with AES-128 and the MRZ as
/// the password.
///
/// Both examples print every value of one PACE run, the terminal's private keys included, so each step can be
/// recomputed from the published inputs.
enum PACEVectors {
    /// One example run.
    struct Example: Sendable {
        /// The appendix.
        let source: String

        /// The MRZ information `f(pi)` is hashed from: document number, date of birth and date of expiry, each with
        /// its check digit.
        let mrz: [UInt8]

        /// `K = SHA-1(MRZ information)`.
        let mrzHash: [UInt8]

        /// `K_pi`, the first 16 bytes of `SHA-1(K || 00000003)`.
        let passwordKey: [UInt8]

        /// The encrypted nonce `z`.
        let encryptedNonce: [UInt8]

        /// The nonce `s = D(K_pi, z)`, CBC with an IV of zero bytes.
        let nonce: [UInt8]

        /// The terminal's private key of the mapping.
        let terminalMappingPrivateKey: [UInt8]

        /// The terminal's public key of the mapping.
        let terminalMappingPublicKey: [UInt8]

        /// The chip's public key of the mapping.
        let chipMappingPublicKey: [UInt8]

        /// The mapping point `H`, the terminal's private key times the chip's public key.
        let mappingPoint: [UInt8]

        /// The mapped generator `[s]G + H`.
        let mappedGenerator: [UInt8]

        /// The terminal's private key of the key agreement.
        let terminalPrivateKey: [UInt8]

        /// The terminal's public key of the key agreement, on the mapped generator.
        let terminalPublicKey: [UInt8]

        /// The chip's public key of the key agreement.
        let chipPublicKey: [UInt8]

        /// The shared secret.
        let sharedSecret: [UInt8]

        /// `K_Enc`, the first 16 bytes of `SHA-1(shared secret || 00000001)`.
        let encryptionKey: [UInt8]

        /// `K_MAC`, the first 16 bytes of `SHA-1(shared secret || 00000002)`.
        let macKey: [UInt8]
    }

    /// Appendix G.1.
    static let genericMapping = Example(
        source: "ICAO Doc 9303 Part 11, Appendix G.1",
        mrz: Array("T22000129364081251010318".utf8),
        mrzHash: hex("7E2D2A41C74EA0B38CD36F863939BFA8E9032AAD"),
        passwordKey: hex("89DED1B26624EC1E634C1989302849DD"),
        encryptedNonce: hex("95A3A016522EE98D01E76CB6B98B42C3"),
        nonce: hex("3F00C4D39D153F2B2A214A078D899B22"),
        terminalMappingPrivateKey: hex("7F4EF07B9EA82FD78AD689B38D0BC78CF21F249D953BC46F4C6E19259C010F99"),
        terminalMappingPublicKey: hex(
            "04",
            "7ACF3EFC982EC45565A4B155129EFBC74650DCBFA6362D896FC70262E0C2CC5E",
            "544552DCB6725218799115B55C9BAA6D9F6BC3A9618E70C25AF71777A9C4922D"
        ),
        chipMappingPublicKey: hex(
            "04",
            "824FBA91C9CBE26BEF53A0EBE7342A3BF178CEA9F45DE0B70AA601651FBA3F57",
            "30D8C879AAA9C9F73991E61B58F4D52EB87A0A0C709A49DC63719363CCD13C54"
        ),
        mappingPoint: hex(
            "04",
            "60332EF2450B5D247EF6D3868397D398852ED6E8CAF6FFEEF6BF85CA57057FD5",
            "0840CA7415BAF3E43BD414D35AA4608B93A2CAF3A4E3EA4E82C9C13D03EB7181"
        ),
        mappedGenerator: hex(
            "04",
            "8CED63C91426D4F0EB1435E7CB1D74A46723A0AF21C89634F65A9AE87A9265E2",
            "8C879506743F8611AC33645C5B985C80B5F09A0B83407C1B6A4D857AE76FE522"
        ),
        terminalPrivateKey: hex("A73FB703AC1436A18E0CFA5ABB3F7BEC7A070E7A6788486BEE230C4A22762595"),
        terminalPublicKey: hex(
            "04",
            "2DB7A64C0355044EC9DF190514C625CBA2CEA48754887122F3A5EF0D5EDD301C",
            "3556F3B3B186DF10B857B58F6A7EB80F20BA5DC7BE1D43D9BF850149FBB36462"
        ),
        chipPublicKey: hex(
            "04",
            "9E880F842905B8B3181F7AF7CAA9F0EFB743847F44A306D2D28C1D9EC65DF6DB",
            "7764B22277A2EDDC3C265A9F018F9CB852E111B768B326904B59A0193776F094"
        ),
        sharedSecret: hex("28768D20701247DAE81804C9E780EDE582A9996DB4A315020B2733197DB84925"),
        encryptionKey: hex("F5F0E35C0D7161EE6724EE513A0D9A7F"),
        macKey: hex("FE251C7858B356B24514B3BD5F4297D1")
    )

    /// The authentication tokens of Appendix G.1: the input data of each token and its MAC, the first 8 bytes of the
    /// AES-CMAC with `K_MAC`.
    static let genericMappingTokens: [(input: [UInt8], token: [UInt8])] = [
        (
            hex(
                "7F494F060A04007F000702020402028641049E880F842905B8B3181F7AF7CAA9",
                "F0EFB743847F44A306D2D28C1D9EC65DF6DB7764B22277A2EDDC3C265A9F018F",
                "9CB852E111B768B326904B59A0193776F094"
            ),
            hex("C2B0BD78D94BA866")
        ),
        (
            hex(
                "7F494F060A04007F000702020402028641042DB7A64C0355044EC9DF190514C6",
                "25CBA2CEA48754887122F3A5EF0D5EDD301C3556F3B3B186DF10B857B58F6A7E",
                "B80F20BA5DC7BE1D43D9BF850149FBB36462"
            ),
            hex("3ABB9674BCE93C08")
        )
    ]

    /// Appendix I.1.
    static let chipAuthenticationMapping = Example(
        source: "ICAO Doc 9303 Part 11, Appendix I.1",
        mrz: Array("C11T002JM496081222310314".utf8),
        mrzHash: hex("894D03F148C6265E89845B218856EA34D00EF8E8"),
        passwordKey: hex("4E6F6FBF7BE748B932C7B74161BBA9DF"),
        encryptedNonce: hex("CB60E8E0D85B76A9BD304747C2AD42E2"),
        nonce: hex("658B860BC94DF6F044FCE6D5C82CF8E5"),
        terminalMappingPrivateKey: hex("5D8BB87BD74D985A4B7D4325B9F7B976FE835122773400798914AA22738135CC"),
        terminalMappingPublicKey: hex(
            "04",
            "7F1D410ADB7DDB3B84BF1030800981A9105D7457B4A3ADE002384F3086C67EDE",
            "1AB889104A27DB6D842B019020FBF3CEACB0DC627F7BDCAC29969E19D0E553C1"
        ),
        chipMappingPublicKey: hex(
            "04",
            "A234236AA9B9621E8EFB73B5245C0E09D2576E5277183C1208BDD55280CAE8B3",
            "04F365713A356E65A451E165ECC9AC0AC46E3771342C8FE5AEDD092685338E23"
        ),
        mappingPoint: hex(
            "04",
            "2C1DCC1773346492C6636A36EE4B965E292E9AAE7EE37736EF58B9D0A043F348",
            "403A8CF33CA7DC0D9DF61D0889CE24424FF97C1AAD48A5CA2A554B071EF7638D"
        ),
        mappedGenerator: hex(
            "04",
            "89F0B5EABF3BE293C75903A3986131925C9F5B515CA95AF485DC7E886F03245D",
            "44BEFB2DD3A0DBD71CB5E618971CF4747F12B79E548379A40E45963BAAF3E829"
        ),
        terminalPrivateKey: hex("76ECFDAA9841C323A3F5FC5E88B88DB3EFF7E35EBF57A7E6946CB630006C2120"),
        terminalPublicKey: hex(
            "04",
            "446C934084D9DAB863944F219520076C29EE3F7AE6722B11FF319EC1C7728F95",
            "5483400BFF60BF0C5929270009277DC2A515E12575010AD9BA916CF1BF86FEFC"
        ),
        chipPublicKey: hex(
            "04",
            "02AD566F3C6EC7F9324509AD50A51FA52030782A4968FCFEDF737DAEA9933331",
            "11C3B9B4C2287789BD137E7F8AA882E2A3C633CCD6ECC2C63C57AD401A09C2E1"
        ),
        sharedSecret: hex("67950559D0C06B4D4B86972D14460837461087F8419FDBC36AAF6CEAAC462832"),
        encryptionKey: hex("0A9DA4DB03BDDE39FC5202BC44B2E89E"),
        macKey: hex("4B1C06491ED5140CA2B537D344C6C0B1")
    )

    /// The Chip Authentication of Appendix I.1: the IV `E(K_Enc, -1)`, the Encrypted Chip Authentication Data, the
    /// decrypted `CA_IC` (the first 32 bytes of the plaintext), the chip's static public key `PK_IC`, and
    /// `PK_Map,IC = KA(CA_IC, PK_IC)`, the chip's public key of the mapping.
    static let chipAuthentication = (
        iv: hex("F6A3B75A1E933941DD7A13E2520779DF"),
        encryptedData: hex(
            "1EEA964DAAE372AC990E3EFDE6333353BFC89A6704D93DA8798CF77F5B7A54BD",
            "10CBA372B42BE0B9B5F28AA8DE2F4F92"
        ),
        data: hex("85DC3FA93D0952BFA82F5FD189EE75BD82F11D1F0B8ED4BF5319AC9B53C426B3"),
        chipPublicKey: hex(
            "04",
            "1872709494399E7470A6431BE25E83EEE24FEA568C2ED28DB48E05DB3A610DC8",
            "84D256A40E35EFCB59BF6753D3A489D28C7A4D973C2DA138A6E7A4A08F68E16F"
        )
    )
}
