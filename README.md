# Alpine

Alpine is a Rust packet processing engine for iOS and macOS. Its Swift API
accepts batches of IP packets, routes TCP and UDP traffic, and returns reply
packets through a callback. The host app manages the tunnel and network settings.

| Platform | Minimum version | Architecture |
| --- | --- | --- |
| iOS | 17 | arm64 |
| iOS Simulator | 17 | arm64 |
| macOS | 14 | arm64 |

## Add Alpine to an Xcode project

In **File → Add Package Dependencies**, enter
`https://github.com/purkylin/Alpine.git`. Choose a published
[release](https://github.com/purkylin/Alpine/releases) and add the **Alpine**
product to the target that processes packets.

Versioned releases include a Swift wrapper and a prebuilt Rust XCFramework.
SwiftPM downloads the archive and verifies its checksum. This works on Xcode
Cloud without a Rust toolchain. The `main` branch expects a local build.

## Start an engine

This example sends traffic directly to its destination. Supply a writer that
returns whether the tunnel accepted the reply packets.

```swift
import Alpine
import Foundation

func startEngine(
    write: @escaping @Sendable ([Data]) -> Bool
) throws -> AlpineEngine {
    let settings = Data(#"{"outbound":{"type":"direct"}}"#.utf8)
    return try AlpineEngine(configuration: settings, write: write)
}
```

Keep the engine alive for the tunnel session. Call `AlpineEngine.frame(_:)`
on incoming packets, then pass the framed data to `push(_:)`. The return
value counts **bytes consumed**. Retry any remaining bytes before reading
another batch. Call `stop()` on the owning queue when the session ends.

See the [Apple integration guide](apple-meow/README.md) for packet limits,
threading, proxy configuration, and provider imports.

## Build from source

On an Apple Silicon Mac, install Xcode, Rust via rustup, CMake, Python 3,
and the Protocol Buffers compiler (`protoc`). From the repository root, run

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
bash scripts/apple.sh
swift build -c release
```

The script creates `Artifacts/AlpineFFI.xcframework`. Rebuild it after
changing the Rust engine or [C headers](include/AlpineFFI.h). Add the
repository root as a local Swift package to test changes in Xcode.

Run the Apple engine tests on macOS with

```sh
cargo test --manifest-path apple-meow/Cargo.toml --locked
```

## Experimental CLI

The root Cargo project provides a separate loopback proxy for testing
SOCKS5 CONNECT and HTTP CONNECT. The [direct example](examples/direct.json)
listens on `127.0.0.1:1080` and connects directly to each destination.

```sh
cargo test --locked
cargo run --locked --bin alpine -- examples/direct.json
```

## Publish from a Mac

With the build tools above, Git push access, and an authenticated rclone
remote named `r2:`, run the following from a clean checkout.

```sh
./scripts/release.sh 1.0.0
```

Choose an unused version. The script builds the current commit in a temporary
worktree and reuses a separate Cargo cache. It uploads the archive to
`r2:storage/alpine/<version>/` and verifies the download from
`https://cdn.9228.eu/alpine/<version>/AlpineFFI.xcframework.zip` before
pushing a single SwiftPM tag. The local manifest and branch stay unchanged.
If the final push fails, retry the printed Git command without rebuilding.

## Publish with GitHub Actions

Use this alternative with a fresh version if you prefer GitHub Releases for hosting.

Open [Release Alpine](https://github.com/purkylin/Alpine/actions/workflows/release.yml)
and click **Run workflow**. Select the branch, enter an unused version such
as `1.0.0` without a prefix, and click **Run workflow** to start the build.

The workflow builds all three slices, strips debug and local symbols, and
packages the XCFramework. It tags a separate commit containing the download
URL and checksum with the version you entered, then uploads the ZIP to GitHub
Releases. Wait for the upload to finish before selecting that version in Xcode.
