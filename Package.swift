// swift-tools-version: 6.2

import PackageDescription

/// Settings for every target: warnings fail the build, and every use of an unsafe construct is marked.
let strictSettings: [SwiftSetting] = [
    .treatAllWarnings(as: .error),
    .strictMemorySafety()
]

let package = Package(
    name: "pace-crypto-swift",
    platforms: [
        .iOS(.v15),
        .macOS(.v12)
    ],
    products: [
        .library(name: "PACECrypto", targets: ["PACECrypto"]),
        .library(name: "PACECryptoConformance", targets: ["PACECryptoConformance"])
    ],
    dependencies: [
        // For development only: SwiftLint's command plugin (`swift package plugin swiftlint`). No target uses it, so it
        // never runs in the build of an app.
        .package(url: "https://github.com/SimplyDanny/SwiftLintPlugins.git", from: "0.65.1")
    ],
    targets: [
        .target(
            name: "PACECrypto",
            swiftSettings: strictSettings
        ),
        .target(
            name: "PACECryptoConformance",
            dependencies: ["PACECrypto"],
            swiftSettings: strictSettings
        ),
        .testTarget(
            name: "PACECryptoTests",
            dependencies: [
                "PACECrypto",
                "PACECryptoConformance"
            ],
            swiftSettings: strictSettings
        )
    ],
    swiftLanguageModes: [.v6]
)
