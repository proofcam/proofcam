// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ProofCamCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(name: "ProofCamCore", targets: ["ProofCamCore"]),
    ],
    targets: [
        .target(name: "ProofCamCore"),
        .testTarget(name: "ProofCamCoreTests", dependencies: ["ProofCamCore"]),
    ]
)
