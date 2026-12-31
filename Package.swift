// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Alpine", platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "Alpine", targets: ["Alpine"])],
    targets: [
        .binaryTarget(name: "AlpineFFI", url: "https://cdn.9228.eu/alpine/1.0.0/AlpineFFI.xcframework.zip", checksum: "d43ec9d8d344136b78e2e098923f5f5a40a8e4ded8b86290c1e5b45a556e0722"),
        .target(name: "Alpine", dependencies: ["AlpineFFI"], linkerSettings: [
            .linkedFramework("Security"), .linkedFramework("SystemConfiguration"), .linkedLibrary("resolv"), .linkedLibrary("c++")
        ])
    ])
