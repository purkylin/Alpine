#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=17.0
export MACOSX_DEPLOYMENT_TARGET=14.0
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios_sim="--target=arm64-apple-ios17.0-simulator -isysroot $(xcrun --sdk iphonesimulator --show-sdk-path)"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios="--target=arm64-apple-ios17.0 -isysroot $(xcrun --sdk iphoneos --show-sdk-path)"
for target in aarch64-apple-darwin aarch64-apple-ios-sim aarch64-apple-ios; do
    cargo build --manifest-path apple-meow/Cargo.toml --locked --release --lib --target "$target"
done
python3 - <<'PY'
from pathlib import Path
import shutil,plistlib
root=Path("Artifacts/AlpineFFI.xcframework")
libs=[]
for target,platform,variant in [("ios","ios",""),("ios-sim","ios","-simulator"),("darwin","macos","")]:
    name=platform+"-arm64"+variant
    directory=root/name
    directory.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(f"apple-meow/target/aarch64-apple-{target}/release/libkingproxy_meow.a",directory/"libAlpineFFI.a")
    shutil.copytree("include",directory/"Headers",dirs_exist_ok=True)
    lib=dict(LibraryIdentifier=name,LibraryPath="libAlpineFFI.a",HeadersPath="Headers",SupportedArchitectures=["arm64"],SupportedPlatform=platform)
    if variant: lib["SupportedPlatformVariant"]="simulator"
    libs.append(lib)
(root/"Info.plist").write_bytes(plistlib.dumps(dict(CFBundlePackageType="XFWK",XCFrameworkFormatVersion="1.0",AvailableLibraries=libs)))
PY
