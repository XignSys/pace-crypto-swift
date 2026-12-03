import PACECrypto

/// A check that an implementation of ``CryptoProvider`` failed.
public struct ConformanceFailure: Error, Sendable, Hashable, CustomStringConvertible {
    /// The name of the check.
    public let check: String

    /// What was expected and what happened.
    ///
    /// The reason names published test data only, never values the implementation computed.
    public let reason: String

    /// The check's name and the reason.
    public var description: String {
        "\(check): \(reason)"
    }
}

/// One check of the conformance suite: published test vectors or a rule of the interface, run against an
/// implementation of ``CryptoProvider``.
///
/// Every implementation must pass every check in ``all``. The checks use no test framework; run them from the tests
/// of the implementation, for example as one parameterized test:
///
/// ```swift
/// @Test(arguments: ConformanceCheck.all)
/// func conformance(_ check: ConformanceCheck) throws {
///     try check.run(on: MyCryptoProvider())
/// }
/// ```
public struct ConformanceCheck: Sendable, CustomStringConvertible {
    /// A short name of what the check covers.
    public let name: String

    /// The documents and sections the expected values and rules come from.
    public let source: String

    /// The check itself.
    private let body: @Sendable (any CryptoProvider) throws -> Void

    /// Creates a check.
    init(_ name: String, source: String, _ body: @escaping @Sendable (any CryptoProvider) throws -> Void) {
        self.name = name
        self.source = source
        self.body = body
    }

    /// The name and the source.
    public var description: String {
        "\(name) (\(source))"
    }

    /// Runs the check against `provider`.
    ///
    /// - Parameter provider: The implementation to check.
    /// - Throws: ``ConformanceFailure`` if the implementation computed another value than the published one, refused
    ///   a valid input, accepted an input it must refuse, or failed with another error than the interface specifies.
    public func run(on provider: any CryptoProvider) throws(ConformanceFailure) {
        do {
            try body(provider)
        } catch let failure as ExpectationFailure {
            throw ConformanceFailure(check: name, reason: failure.reason)
        } catch {
            throw ConformanceFailure(check: name, reason: "unexpected error \(error)")
        }
    }

    /// Every check of the suite.
    public static let all: [ConformanceCheck] =
        hashChecks + aesChecks + cmacChecks + curveChecks + pointChecks + paceChecks + comparisonChecks
}
