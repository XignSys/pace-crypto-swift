# Using the interface

How to implement the interface and how to call it. Adding the package is in the
[README](README.md).

The examples of section 2 follow PACE with ECDH and the Generic Mapping step by step, as BSI
TR-03110 Part 3, A.2, A.3 and F define it. Together they call every function of the interface. They
show the cryptographic part only: the commands to the card, the data objects and the padding are
left to the caller.

## 1. Implementing the interface

### 1.1 The provider and its handles

An implementation conforms to `CryptoProvider`. Private scalars, points and AES keys never leave it
as bytes: it keeps each in an object of its own class and hands out a handle that refers to it.
The class overwrites the value when it is released.

```swift
import PACECrypto

final class MyScalarStorage: PrivateScalarStorage {
    deinit {
        // Overwrite the scalar here.
    }
}

func makeScalar(on curve: Curve) -> PrivateScalar {
    PrivateScalar(curve: curve, storage: MyScalarStorage())
}

func readScalar(_ scalar: borrowing PrivateScalar) throws(CryptoError) -> MyScalarStorage {
    guard let storage = scalar.storage as? MyScalarStorage else {
        throw .foreignHandle
    }

    return storage
}
```

`ECPoint(curve:storage:)` with a `PointStorage` and `AESKey(byteCount:storage:)` with an
`AESKeyStorage` work the same way. An operation that is given a handle of another implementation
throws `CryptoError.foreignHandle`.

### 1.2 The conformance suite

An implementation runs the conformance suite from its tests, for example with Swift Testing:

```swift
import PACECryptoConformance
import Testing

@Test(arguments: ConformanceCheck.all)
func conformance(_ check: ConformanceCheck) throws {
    try check.run(on: MyCryptoProvider())
}
```

Every check must pass. The checks use no test framework, so they can also run from XCTest or from a
program:

```swift
func runConformance(on provider: some CryptoProvider) -> [ConformanceFailure] {
    var failures: [ConformanceFailure] = []

    for check in ConformanceCheck.all {
        do {
            try check.run(on: provider)
        } catch {
            failures.append(error)
        }
    }

    return failures
}
```

A check has a `name` and a `source`, the documents and sections its expected values come from. A
`ConformanceFailure` has the name of the `check` and a `reason`, which names published test data
only.

## 2. Calling the primitives

A user of the interface calls the primitives through any implementation, here always the parameter
`provider`.

The package is built with strict memory safety, so the examples mark the access to the bytes of a
buffer with `unsafe`. Without that setting the keyword is not needed.

### 2.1 Secret bytes

Secret bytes cross the interface only as `SecretBytes`. A buffer is noncopyable: it has one owner,
and it is overwritten when it is released.

```swift
// A buffer of zero bytes, filled in place.
var buffer = SecretBytes(count: 4)
unsafe buffer.withUnsafeMutableBytes { bytes in
    unsafe bytes.storeBytes(of: 0x2A, toByteOffset: 0, as: UInt8.self)
}

// Read in place; only what is not secret leaves the closure.
let firstByteIsSet = unsafe buffer.withUnsafeBytes { bytes in
    unsafe bytes[0] != 0
}
print(firstByteIsSet, buffer.count)

// Overwritten now and not only when the buffer is released.
buffer.wipe()

// A copy of bytes that are not secret on their own, such as a published test vector.
let vector = SecretBytes(copying: [0x01, 0x02, 0x03])

// The bytes of an array that held a secret; the array is overwritten with zero bytes.
var can: [UInt8] = Array("123456".utf8)
let password = SecretBytes(takingOver: &can)
```

`prefix(_:)` and `appending(_:)` return new buffers; the key derivation below uses both.

### 2.2 The key derivation function

`KDF(K, c) = H(K || c)` (BSI TR-03110 Part 3, A.2.3): the secret, then a counter of 32 bits, hashed;
the AES key is the first bytes of the hash. The counter is 1 for the encryption key, 2 for the MAC
key and 3 for the key that is derived from the password.

```swift
func deriveKey(
    from secret: borrowing SecretBytes,
    counter: UInt8,
    keyByteCount: Int,
    provider: some CryptoProvider
) throws(CryptoError) -> AESKey {
    precondition(AESKey.keyByteCounts.contains(keyByteCount), "AES has keys of 16, 24 and 32 bytes.")

    // SHA-1 for AES-128, SHA-256 for AES-192 and AES-256.
    let algorithm: HashAlgorithm = keyByteCount == 16 ? .sha1 : .sha256

    precondition(algorithm.digestByteCount >= keyByteCount, "The hash must be at least as long as the key.")

    // The counter is a 32-bit big-endian integer.
    let input = secret.appending([0, 0, 0, counter])
    let digest = try provider.hash(algorithm, of: input)

    // The key is the first bytes of the hash; the provider takes the buffer over.
    return try provider.aesKey(digest.prefix(keyByteCount))
}
```

The password key is derived from the encoded password: the characters of a CAN, a PIN or a PUK, or
the SHA-1 hash of the MRZ information (BSI TR-03110 Part 3, Table 5).

```swift
func passwordKey(
    can: inout [UInt8],
    keyByteCount: Int,
    provider: some CryptoProvider
) throws(CryptoError) -> AESKey {
    let password = SecretBytes(takingOver: &can)

    return try deriveKey(from: password, counter: 3, keyByteCount: keyByteCount, provider: provider)
}

func passwordKey(
    mrzInformation: borrowing SecretBytes,
    keyByteCount: Int,
    provider: some CryptoProvider
) throws(CryptoError) -> AESKey {
    let password = try provider.hash(.sha1, of: mrzInformation)

    return try deriveKey(from: password, counter: 3, keyByteCount: keyByteCount, provider: provider)
}
```

### 2.3 The nonce

The card sends its nonce encrypted with the password key; it is decrypted with AES in CBC mode and
an IV of zero bytes (BSI TR-03110 Part 3, A.3.3). The result stays in a `SecretBytes`.

```swift
func decryptNonce(
    _ encryptedNonce: [UInt8],
    passwordKey: consuming AESKey,
    on curve: Curve,
    provider: some CryptoProvider
) throws(CryptoError) -> SecretBytes {
    // A nonce that is longer than the order cannot become a scalar.
    guard encryptedNonce.count <= provider.parameters(of: curve).orderByteCount else {
        throw .scalarTooLong
    }

    let iv = [UInt8](repeating: 0, count: AESKey.blockByteCount)

    return try provider.decryptCBC(encryptedNonce, iv: iv, key: passwordKey)
}
```

`passwordKey` is consumed: the key is overwritten when the function returns.

### 2.4 The Generic Mapping

Both sides exchange ephemeral public keys on the generator `G` of the curve, and the terminal maps
the generator: `G' = [s]G + H`, with the nonce `s` and the shared point `H` (BSI TR-03110 Part 3,
A.3.4.1).

An ephemeral key pair is a random scalar and its public key on a generator:

```swift
func publicKey(
    of privateKey: borrowing PrivateScalar,
    on generator: borrowing ECPoint,
    provider: some CryptoProvider
) throws(CryptoError) -> [UInt8] {
    try provider.encode(provider.multiply(generator, by: privateKey))
}

let generator = try provider.generator(of: curve)
let mappingKey = try provider.randomScalar(on: curve)
let terminalMappingKey = try publicKey(of: mappingKey, on: generator, provider: provider)
```

With the card's public key, the generator is mapped:

```swift
func mapGenerator(
    nonce: consuming SecretBytes,
    mappingKey: borrowing PrivateScalar,
    chipMappingKey: [UInt8],
    on curve: Curve,
    provider: some CryptoProvider
) throws(CryptoError) -> ECPoint {
    let generator = try provider.generator(of: curve)

    // Throws `invalidPoint` unless the key is the uncompressed encoding of a point on the curve.
    let chipPoint = try provider.decodePoint(chipMappingKey, on: curve)
    let sharedPoint = try provider.multiply(chipPoint, by: mappingKey)
    let nonceScalar = try provider.scalar(from: nonce, on: curve)
    let nonceTimesGenerator = try provider.multiply(generator, by: nonceScalar)

    return try provider.add(nonceTimesGenerator, sharedPoint)
}
```

The mapped generator is secret and stays a handle; nothing encodes it.

### 2.5 The key agreement and the session keys

Both sides exchange ephemeral public keys on the mapped generator, made as in 2.4 with
`publicKey(of:on:provider:)`. The shared secret is the x-coordinate of the shared point (BSI TR-03111,
section 4.3.1), and the session keys are derived from it (BSI TR-03110 Part 3, A.2.3).

```swift
struct SessionKeys: ~Copyable {
    let encryption: AESKey
    let mac: AESKey
}

func agreeOnKeys(
    privateKey: consuming PrivateScalar,
    chipPublicKey: [UInt8],
    keyByteCount: Int,
    provider: some CryptoProvider
) throws(CryptoError) -> SessionKeys {
    let chipPoint = try provider.decodePoint(chipPublicKey, on: privateKey.curve)

    // The x-coordinate of the shared point, with the length of a field element.
    let secret = try provider.sharedSecret(privateKey, chipPoint)

    return SessionKeys(
        encryption: try deriveKey(from: secret, counter: 1, keyByteCount: keyByteCount, provider: provider),
        mac: try deriveKey(from: secret, counter: 2, keyByteCount: keyByteCount, provider: provider)
    )
}
```

### 2.6 The authentication tokens

A token is the first 8 bytes of the AES-CMAC with the MAC key over a data object that holds the
other side's ephemeral public key (BSI TR-03110 Part 3, A.2.4). The card's token is compared in
constant time.

```swift
let macByteCount = 8

func authenticationToken(
    over publicKeyDataObject: [UInt8],
    key: borrowing AESKey,
    provider: some CryptoProvider
) throws(CryptoError) -> [UInt8] {
    Array(try provider.cmac(publicKeyDataObject, key: key).prefix(macByteCount))
}

func isValid(
    chipToken: [UInt8],
    over terminalPublicKeyDataObject: [UInt8],
    key: borrowing AESKey,
    provider: some CryptoProvider
) throws(CryptoError) -> Bool {
    let expected = try authenticationToken(over: terminalPublicKeyDataObject, key: key, provider: provider)

    return provider.constantTimeEquals(chipToken, expected)
}
```

### 2.7 Secure Messaging

Data is encrypted with AES in CBC mode; the IV is the send sequence counter, one block, encrypted
with the encryption key. The checksum is the first 8 bytes of the AES-CMAC over the send sequence
counter and the padded data objects (BSI TR-03110 Part 3, F.4.2).

```swift
func encrypt(
    _ paddedData: [UInt8],
    sendSequenceCounter: [UInt8],
    keys: borrowing SessionKeys,
    provider: some CryptoProvider
) throws(CryptoError) -> [UInt8] {
    let iv = try provider.encryptBlock(sendSequenceCounter, key: keys.encryption)

    return try provider.encryptCBC(paddedData, iv: iv, key: keys.encryption)
}

func decrypt(
    _ cryptogram: [UInt8],
    sendSequenceCounter: [UInt8],
    keys: borrowing SessionKeys,
    provider: some CryptoProvider
) throws(CryptoError) -> SecretBytes {
    let iv = try provider.encryptBlock(sendSequenceCounter, key: keys.encryption)

    return try provider.decryptCBC(cryptogram, iv: iv, key: keys.encryption)
}

func checksum(
    over paddedDataObjects: [UInt8],
    sendSequenceCounter: [UInt8],
    keys: borrowing SessionKeys,
    provider: some CryptoProvider
) throws(CryptoError) -> [UInt8] {
    Array(try provider.cmac(sendSequenceCounter + paddedDataObjects, key: keys.mac).prefix(macByteCount))
}
```

A received checksum is compared with `constantTimeEquals(_:_:)`, as the token in 2.6. The
decrypted data is still padded and comes back as `SecretBytes`; its bytes are read with
`withUnsafeBytes(_:)`.

### 2.8 Curves and their parameters

`Curve` lists the curves of the interface. `parameters(of:)` gives the domain parameters of one:
`prime`, `a`, `b`, `generator`, `order` and `cofactor` as bytes, and the lengths `fieldByteCount`
and `orderByteCount`.

```swift
/// The curve that explicit domain parameters describe, if it is one of the interface's.
func knownCurve(describedBy parameters: CurveParameters, provider: some CryptoProvider) -> Curve? {
    Curve.allCases.first { provider.parameters(of: $0) == parameters }
}

/// Whether bytes have the length of an uncompressed point on a curve.
func hasPointLength(_ encoded: [UInt8], on curve: Curve, provider: some CryptoProvider) -> Bool {
    encoded.count == 1 + 2 * provider.parameters(of: curve).fieldByteCount
}
```

Parameters that were read from a card are built with
`CurveParameters(prime:a:b:generator:order:cofactor:)` and compared in the same way.

### 2.9 Errors

The primitives that can fail throw `CryptoError`. A case names the rule an input breaks, never the
input itself.

```swift
func describe(_ error: CryptoError) -> String {
    switch error {
    case .invalidLength:
        "A key, an IV, a block, CBC data or a scalar has a length the operation does not accept."
    case .invalidPoint:
        "The bytes are not the uncompressed encoding of a point on the curve."
    case .pointAtInfinity:
        "The result of a point operation is the point at infinity."
    case .scalarTooLong:
        "A scalar is longer than the order of the curve."
    case .curveMismatch:
        "The operands belong to different curves."
    case .foreignHandle:
        "A handle was created by another implementation."
    case .implementationFailure:
        "The implementation failed for a reason of its own."
    }
}
```
