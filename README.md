# PACE crypto interface for Swift

The cryptographic primitives that Password Authenticated Connection Establishment (PACE) with ECDH
and PACE Secure Messaging with AES need (BSI TR-03110 Part 3; ICAO Doc 9303 Part 11), as Swift
protocols and types without an implementation, so that a PACE implementation can run on any
cryptographic library that implements them.

**Status:** the interface and its conformance suite are complete for PACE with ECDH and AES. No
implementation is part of this package; the PACE crypto interface on OpenSSL
(`pace-crypto-openssl-swift`) is one.

How to implement and how to call the interface, with short examples: [USAGE.md](USAGE.md).

## What it contains

- `PACECrypto`: the protocol `CryptoProvider` with the primitives, the handles `PrivateScalar`,
  `ECPoint` and `AESKey`, the buffer `SecretBytes` for secret values, the curves and the errors.
- `PACECryptoConformance`: the conformance suite, `ConformanceCheck.all`, with published test
  vectors and the rules of the interface. Every implementation must pass every check. The checks
  use no test framework, so that an implementation can run them from tests of its own choice.

The interface has no dependencies. It covers the primitives PACE uses and nothing more:

| Primitive | Specification |
|---|---|
| SHA-1, SHA-256 | FIPS 180-4 |
| AES-128, -192, -256: single blocks, CBC without padding | FIPS 197, NIST SP 800-38A |
| AES-CMAC (full length) | NIST SP 800-38B, RFC 4493 |
| comparison in constant time | - |
| curves: brainpoolP192r1, P224r1, P256r1, P320r1, P384r1, P512r1 and NIST P-192, P-224, P-256, P-384, P-521 | RFC 5639, RFC 5114 |
| random private scalar, scalar from bytes, point decoding with the on-curve check, uncompressed encoding, point addition, multiplication with a secret scalar in constant time, the ECDH shared secret `FE2OS(x)` | BSI TR-03111 |

Not part of it: the composition of PACE (key derivation, mapping, authentication tokens, Secure
Messaging), padding, ECDSA, RSA, DH and 3DES.

## Adding the package

In Xcode (File > Add Package Dependencies) or in a `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/XignSys/pace-crypto-swift.git", from: "1.0.0")
],
targets: [
    .target(
        name: "MyTarget",
        dependencies: [.product(name: "PACECrypto", package: "pace-crypto-swift")]
    ),
    .testTarget(
        name: "MyTargetTests",
        dependencies: [
            "MyTarget",
            .product(name: "PACECryptoConformance", package: "pace-crypto-swift")
        ]
    )
]
```

The package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Requirements

- iOS 15 or macOS 12 or newer.
- Swift 6.2 or newer (Xcode 26 or newer); the package uses the Swift 6 language mode.

## Security notes

- Secret values cross the interface only as `SecretBytes`, a noncopyable buffer that overwrites
  its memory with `memset_s` in `wipe()` and when it is released. Noncopyable values cannot be
  printed, dumped or reflected.
- Private scalars, points and AES keys stay inside the implementation as noncopyable handles; the
  implementation overwrites them when they are released. A private scalar never leaves the
  implementation as bytes.
- Multiplications with secret scalars must run in constant time; scalars are limited to the bit
  length of the group order. Point addition is not required to run in constant time.
- The interface logs nothing.
- Copies that the compiler keeps in registers or on the stack, and copies inside an implementation,
  are outside the interface's control.

## Building

```shell
scripts/check
```

`scripts/check` checks the formatting with `swift format` and the sources with SwiftLint, builds
and tests the package on macOS, then builds it for iOS and runs the tests in an iOS simulator.
`scripts/check macos` checks on macOS only. `swift format --in-place --recursive Package.swift
Sources Tests` formats the sources.

SwiftLint runs through its package plugin, so it needs no installation; the package lists
`SwiftLintPlugins` for this alone, and no target uses it. Its rules are in `.swiftlint.yml`.

## Licence

Apache License 2.0, see [LICENSE](LICENSE).
