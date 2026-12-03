/// The cryptographic primitives of PACE with ECDH and of PACE Secure Messaging with AES (BSI TR-03110 Part 3, A.2,
/// A.3 and F; ICAO Doc 9303 Part 11, sections 4.4 and 9.8), implemented by a cryptographic library.
///
/// The interface contains primitives only; the composition of PACE (the key derivation, the mappings, the
/// authentication tokens and Secure Messaging) is left to its user. Secret values cross it only as ``SecretBytes``;
/// private scalars, points and AES keys stay inside the implementation as handles, which the implementation
/// overwrites when they are released. An implementation must pass every check of the conformance suite.
///
/// An operation given a handle created by another implementation throws ``CryptoError/foreignHandle``. Operations
/// do not modify their operands. Implementations are `Sendable`; the handles they create are not.
public protocol CryptoProvider: Sendable {
    // MARK: - Curves

    /// The domain parameters of `curve`.
    ///
    /// - Parameter curve: The curve.
    /// - Returns: The parameters `(p, a, b, G, n, h)`.
    func parameters(of curve: Curve) -> CurveParameters

    /// A private scalar chosen uniformly at random from `[1, n-1]` (BSI TR-03111, section 4.1.3).
    ///
    /// - Parameter curve: The curve.
    /// - Returns: The scalar.
    /// - Throws: ``CryptoError/implementationFailure`` if no random scalar could be drawn.
    func randomScalar(on curve: Curve) throws(CryptoError) -> PrivateScalar

    /// A private scalar from its big-endian unsigned encoding, such as the PACE nonce or a published private key.
    ///
    /// A value of `n` or more is used modulo `n` by the operations; the length limit keeps every multiplication
    /// within the implementation's constant-time path.
    ///
    /// - Parameters:
    ///   - bytes: The encoding; from 1 byte to ``CurveParameters/orderByteCount`` bytes, with a value of at most as
    ///     many bits as `n`. Not modified.
    ///   - curve: The curve.
    /// - Returns: The scalar.
    /// - Throws: ``CryptoError/invalidLength`` if `bytes` is empty, ``CryptoError/scalarTooLong`` if it has more
    ///   bytes than the order or its value has more bits than the order.
    func scalar(from bytes: borrowing SecretBytes, on curve: Curve) throws(CryptoError) -> PrivateScalar

    /// The generator `G` of `curve`.
    ///
    /// - Parameter curve: The curve.
    /// - Returns: The generator.
    /// - Throws: ``CryptoError/implementationFailure`` if the implementation failed.
    func generator(of curve: Curve) throws(CryptoError) -> ECPoint

    /// Decodes a point in uncompressed encoding and checks that it lies on the curve (BSI TR-03111, section 3.2.1),
    /// as a received ephemeral public key must be validated (BSI TR-03110 Part 3, A.2.2).
    ///
    /// - Parameters:
    ///   - encoded: `04`, then the x- and y-coordinate, each of ``CurveParameters/fieldByteCount`` bytes.
    ///   - curve: The curve.
    /// - Returns: The point.
    /// - Throws: ``CryptoError/invalidPoint`` if `encoded` is not the uncompressed encoding of a point on the curve:
    ///   another first byte (compressed points and the point at infinity included), another length, a coordinate of
    ///   `p` or more, or a point that does not satisfy the curve equation.
    func decodePoint(_ encoded: [UInt8], on curve: Curve) throws(CryptoError) -> ECPoint

    /// Encodes a point in uncompressed encoding (BSI TR-03111, section 3.2.1).
    ///
    /// - Parameter point: The point.
    /// - Returns: `04`, then the x- and y-coordinate, each of ``CurveParameters/fieldByteCount`` bytes.
    /// - Throws: ``CryptoError/foreignHandle`` or ``CryptoError/implementationFailure``.
    func encode(_ point: borrowing ECPoint) throws(CryptoError) -> [UInt8]

    /// The sum `P + Q`, as the PACE Generic Mapping computes `[s]G + H` (BSI TR-03110 Part 3, A.3.4.1).
    ///
    /// Unlike ``multiply(_:by:)``, the addition is not required to run in constant time: an implementation may take
    /// another path for the special cases of the group law, such as equal points.
    ///
    /// - Parameters:
    ///   - first: The first point.
    ///   - second: The second point, on the same curve.
    /// - Returns: The sum.
    /// - Throws: ``CryptoError/curveMismatch`` if the points lie on different curves,
    ///   ``CryptoError/pointAtInfinity`` if the sum is the point at infinity.
    func add(_ first: borrowing ECPoint, _ second: borrowing ECPoint) throws(CryptoError) -> ECPoint

    /// The product `[k]P` of a point and a secret scalar, computed in constant time.
    ///
    /// This covers the public key `[d]G`, the mapping point `H = [d]PK` and `[s]G` of the Generic Mapping (BSI
    /// TR-03110 Part 3, A.3.4.1), a public key on a mapped generator, and the key agreement check of the Chip
    /// Authentication Mapping (ICAO Doc 9303 Part 11, section 4.4.3.5).
    ///
    /// - Parameters:
    ///   - point: The point `P`.
    ///   - scalar: The scalar `k`, on the same curve.
    /// - Returns: The product.
    /// - Throws: ``CryptoError/curveMismatch`` if the operands belong to different curves,
    ///   ``CryptoError/pointAtInfinity`` if the product is the point at infinity.
    func multiply(_ point: borrowing ECPoint, by scalar: borrowing PrivateScalar) throws(CryptoError) -> ECPoint

    /// The shared secret of the key agreement ECKA, `FE2OS(x)` of the point `[k]P`, computed in constant time (BSI
    /// TR-03111, sections 3.1.3 and 4.3.1; on curves with cofactor 1 without cofactor multiplication).
    ///
    /// - Parameters:
    ///   - scalar: The own private scalar `k`.
    ///   - point: The other side's public point, on the same curve.
    /// - Returns: The x-coordinate of `[k]P`, of ``CurveParameters/fieldByteCount`` bytes, leading zero bytes
    ///   included.
    /// - Throws: ``CryptoError/curveMismatch`` if the operands belong to different curves,
    ///   ``CryptoError/pointAtInfinity`` if `[k]P` is the point at infinity.
    func sharedSecret(_ scalar: borrowing PrivateScalar, _ point: borrowing ECPoint) throws(CryptoError) -> SecretBytes

    // MARK: - Hash functions

    /// The hash of `input`, for the key derivation `H(K || c)` (BSI TR-03110 Part 3, A.2.3) and the MRZ password.
    ///
    /// - Parameters:
    ///   - algorithm: The hash function.
    ///   - input: The input. Not modified.
    /// - Returns: The hash, of ``HashAlgorithm/digestByteCount`` bytes.
    /// - Throws: ``CryptoError/implementationFailure`` if the implementation failed.
    func hash(_ algorithm: HashAlgorithm, of input: borrowing SecretBytes) throws(CryptoError) -> SecretBytes

    // MARK: - AES

    /// An AES key from its bytes, which the key takes over.
    ///
    /// - Parameter bytes: 16, 24 or 32 bytes; overwritten when the call ends, whatever its outcome.
    /// - Returns: The key.
    /// - Throws: ``CryptoError/invalidLength`` for another length.
    func aesKey(_ bytes: consuming SecretBytes) throws(CryptoError) -> AESKey

    /// Encrypts whole blocks with AES in CBC mode without padding (NIST SP 800-38A, section 6.2), as BSI TR-03110
    /// Part 3, F.4.2.1 encrypts Secure Messaging data.
    ///
    /// - Parameters:
    ///   - data: The plaintext, whole blocks of ``AESKey/blockByteCount`` bytes; may be empty.
    ///   - iv: The IV, one block.
    ///   - key: The key.
    /// - Returns: The ciphertext, as long as `data`.
    /// - Throws: ``CryptoError/invalidLength`` if `data` is not whole blocks or `iv` is not one block.
    func encryptCBC(_ data: [UInt8], iv: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8]

    /// Decrypts whole blocks with AES in CBC mode without padding (NIST SP 800-38A, section 6.2), as BSI TR-03110
    /// Part 3, A.3.3 decrypts the PACE nonce and F.4.2.1 decrypts Secure Messaging data.
    ///
    /// - Parameters:
    ///   - data: The ciphertext, whole blocks of ``AESKey/blockByteCount`` bytes; may be empty.
    ///   - iv: The IV, one block.
    ///   - key: The key.
    /// - Returns: The plaintext, as long as `data`; secret, because it may be a nonce.
    /// - Throws: ``CryptoError/invalidLength`` if `data` is not whole blocks or `iv` is not one block.
    func decryptCBC(_ data: [UInt8], iv: [UInt8], key: borrowing AESKey) throws(CryptoError) -> SecretBytes

    /// Encrypts a single block with AES, `E(K, x)` (FIPS 197), as for the Secure Messaging IV `E(K_Enc, SSC)` (BSI
    /// TR-03110 Part 3, F.4.2.1).
    ///
    /// - Parameters:
    ///   - block: One block of ``AESKey/blockByteCount`` bytes.
    ///   - key: The key.
    /// - Returns: The encrypted block.
    /// - Throws: ``CryptoError/invalidLength`` if `block` is not one block.
    func encryptBlock(_ block: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8]

    /// The AES-CMAC of `data` (NIST SP 800-38B, RFC 4493), with its full length of 16 bytes.
    ///
    /// BSI TR-03110 Part 3, A.2.4.2 and F.4.2.2 use the first 8 bytes; truncating is left to the caller.
    ///
    /// - Parameters:
    ///   - data: The message; any length, empty included.
    ///   - key: The key.
    /// - Returns: The MAC of ``AESKey/blockByteCount`` bytes.
    /// - Throws: ``CryptoError/implementationFailure`` if the implementation failed.
    func cmac(_ data: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8]

    // MARK: - Comparison

    /// Whether `a` and `b` are equal, in time that depends on their lengths only, for MACs and authentication tokens.
    ///
    /// - Parameters:
    ///   - a: The first value.
    ///   - b: The second value.
    /// - Returns: `true` if both have the same length and the same bytes.
    func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool
}
