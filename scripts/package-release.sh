#!/bin/bash
# Run only in a disposable release checkout. The tagged manifest uses the ZIP.
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:?missing version}"
base_url="${ALPINE_RELEASE_BASE_URL:-https://github.com/${2:?missing owner/repo}/releases/download}"
archive=Artifacts/AlpineFFI.xcframework.zip
test ! -e "$archive"
for platform in ios-arm64 ios-arm64-simulator macos-arm64; do
    library="Artifacts/AlpineFFI.xcframework/$platform/libAlpineFFI.a"
    test "$(xcrun lipo -archs "$library")" = arm64
    # Rewriting native assembly objects can break their Mach-O relocations.
    # Replace only Rust codegen units, preserving duplicate native members.
    (
        archive_path="$PWD/$library"
        scratch=$(mktemp -d)
        trap 'rm -rf "$scratch"' EXIT
        cd "$scratch"
        ar -t "$archive_path" | grep '\.rcgu\.o$' > members
        test -z "$(sort members | uniq -d)"
        xargs ar -x "$archive_path" < members
        xcrun strip -S -x ./*.rcgu.o
        ar -r "$archive_path" ./*.rcgu.o
    )
    xcrun ranlib "$library"
done
# A library-only Swift build does not exercise the final executable link.
printf '%s\n' '#include "AlpineFFI.h"' 'int main(void) { return (int)alpine_active_flows(); }' > Artifacts/check.c
xcrun clang -arch arm64 -Iinclude Artifacts/check.c \
    Artifacts/AlpineFFI.xcframework/macos-arm64/libAlpineFFI.a \
    -framework Security -framework SystemConfiguration -framework CoreFoundation \
    -lresolv -lc++ -o Artifacts/check
Artifacts/check
swift build -c release
(cd Artifacts && zip -Xqr9 AlpineFFI.xcframework.zip AlpineFFI.xcframework -x '*/.DS_Store')
du -h "$archive"
checksum=$(swift package compute-checksum "$archive")
python3 - "$version" "$base_url" "$checksum" <<'PY'
from pathlib import Path
import sys
version, base_url, checksum = sys.argv[1:]
manifest = Path("Package.swift")
source = manifest.read_text()
local = 'path: "Artifacts/AlpineFFI.xcframework"'
if source.count(local) != 1:
    sys.exit("Expected one local AlpineFFI binary target")
url = f"{base_url}/{version}/AlpineFFI.xcframework.zip"
manifest.write_text(source.replace(local, f'url: "{url}", checksum: "{checksum}"'))
PY
swift package dump-package >/dev/null
