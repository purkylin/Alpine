// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "Alpine", platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "Alpine", targets: ["Alpine"])],
    targets: [
        .binaryTarget(name: "AlpineFFI", url: "https://cdn.9228.eu/alpine/1.0.1/AlpineFFI.xcframework.zip", checksum: "487361a499f8c60505ad06c598e1aeaa0061491ca1397c8fd55a165950ab6401"),
        .target(name: "Alpine", dependencies: ["AlpineFFI"], linkerSettings: [
            .linkedFramework("Security"), .linkedFramework("SystemConfiguration"), .linkedLibrary("resolv"), .linkedLibrary("c++")
        ])
    ])
