import PACECrypto
import PACECryptoConformance
import Testing

/// The conformance suite itself.
///
/// It covers every curve, its checks are distinct, and each check fails against an implementation that computes
/// nothing and refuses nothing. The suite passes only against a real implementation, which runs it from its own tests.
@Suite("Conformance suite")
struct ConformanceSuiteTests {
    @Test("the suite has checks with distinct names and sources")
    func distinctChecks() {
        let checks = ConformanceCheck.all

        #expect(!checks.isEmpty)
        #expect(Set(checks.map(\.description)).count == checks.count)
        #expect(checks.allSatisfy { !$0.source.isEmpty })
    }

    @Test("the suite covers every curve")
    func everyCurve() {
        for curve in Curve.allCases {
            let name = "\(curve)"

            #expect(ConformanceCheck.all.contains { $0.name == "parameters of \(name)" })
            #expect(ConformanceCheck.all.contains { $0.name == "group relations on \(name)" })
            #expect(ConformanceCheck.all.contains { $0.name == "point decoding on \(name)" })
        }
    }

    @Test("every check fails against an implementation that computes nothing", arguments: ConformanceCheck.all)
    func failsWithoutComputation(_ check: ConformanceCheck) {
        #expect(throws: ConformanceFailure.self) {
            try check.run(on: NothingProvider())
        }
    }
}

/// An implementation of the interface that computes nothing: it accepts every input and returns zero bytes, and
/// compares everything as equal.
private struct NothingProvider: CryptoProvider {
    /// The storage of every handle.
    private final class Nothing: PrivateScalarStorage, PointStorage, AESKeyStorage {}

    func parameters(of curve: Curve) -> CurveParameters {
        CurveParameters(prime: [0], a: [0], b: [0], generator: [0], order: [0], cofactor: [0])
    }

    func randomScalar(on curve: Curve) throws(CryptoError) -> PrivateScalar {
        PrivateScalar(curve: curve, storage: Nothing())
    }

    func scalar(from bytes: borrowing SecretBytes, on curve: Curve) throws(CryptoError) -> PrivateScalar {
        PrivateScalar(curve: curve, storage: Nothing())
    }

    func generator(of curve: Curve) throws(CryptoError) -> ECPoint {
        ECPoint(curve: curve, storage: Nothing())
    }

    func decodePoint(_ encoded: [UInt8], on curve: Curve) throws(CryptoError) -> ECPoint {
        ECPoint(curve: curve, storage: Nothing())
    }

    func encode(_ point: borrowing ECPoint) throws(CryptoError) -> [UInt8] {
        [0]
    }

    func add(_ p: borrowing ECPoint, _ q: borrowing ECPoint) throws(CryptoError) -> ECPoint {
        ECPoint(curve: p.curve, storage: Nothing())
    }

    func multiply(_ point: borrowing ECPoint, by k: borrowing PrivateScalar) throws(CryptoError) -> ECPoint {
        ECPoint(curve: point.curve, storage: Nothing())
    }

    func sharedSecret(_ k: borrowing PrivateScalar, _ point: borrowing ECPoint) throws(CryptoError) -> SecretBytes {
        SecretBytes(count: 1)
    }

    func hash(_ algorithm: HashAlgorithm, of input: borrowing SecretBytes) throws(CryptoError) -> SecretBytes {
        SecretBytes(count: algorithm.digestByteCount)
    }

    func aesKey(_ bytes: consuming SecretBytes) throws(CryptoError) -> AESKey {
        AESKey(byteCount: bytes.count, storage: Nothing())
    }

    func encryptCBC(_ data: [UInt8], iv: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8] {
        [UInt8](repeating: 0, count: data.count)
    }

    func decryptCBC(_ data: [UInt8], iv: [UInt8], key: borrowing AESKey) throws(CryptoError) -> SecretBytes {
        SecretBytes(count: data.count)
    }

    func encryptBlock(_ block: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8] {
        [UInt8](repeating: 0, count: block.count)
    }

    func cmac(_ data: [UInt8], key: borrowing AESKey) throws(CryptoError) -> [UInt8] {
        [UInt8](repeating: 0, count: AESKey.blockByteCount)
    }

    func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        true
    }
}
