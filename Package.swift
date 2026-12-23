// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Alpine", platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "Alpine", targets: ["Alpine"])],
    targets: [
        .binaryTarget(name: "AlpineFFI", path: "Artifacts/AlpineFFI.xcframework"),
        .target(name: "Alpine", dependencies: ["AlpineFFI"], linkerSettings: [
            .linkedFramework("Security"), .linkedFramework("SystemConfiguration"), .linkedLibrary("resolv"), .linkedLibrary("c++")
        ])
    ])
