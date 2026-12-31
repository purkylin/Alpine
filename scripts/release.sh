#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || ! "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "Usage: ./scripts/release.sh 1.0.0" >&2
    exit 2
fi
version=$1
export ALPINE_RELEASE_BASE_URL=https://cdn.9228.eu/alpine
file=AlpineFFI.xcframework.zip
remote="r2:storage/alpine/$version/$file"
url="$ALPINE_RELEASE_BASE_URL/$version/$file"
for tool in git cargo swift xcrun rclone curl python3 zip; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
if [[ -n "$(git status --porcelain)" ]]; then
    echo "Commit local changes before releasing." >&2
    exit 1
fi
existing=$(git ls-remote --tags origin "refs/tags/$version")
if [[ -n "$existing" ]] || git show-ref --verify --quiet "refs/tags/$version"; then
    echo "Version $version already exists." >&2
    exit 1
fi
root=$PWD
commit=$(git rev-parse HEAD)
work=$(mktemp -d)
trap 'git -C "$root" worktree remove --force "$work/source" && rmdir "$work"' EXIT
git worktree add --detach "$work/source" "$commit"
cd "$work/source"
# Reuse Cargo outputs without touching development builds.
export CARGO_TARGET_DIR="$root/apple-meow/target/distribution"
mkdir -p "$CARGO_TARGET_DIR"
ln -s "$CARGO_TARGET_DIR" apple-meow/target
export CARGO_PROFILE_RELEASE_OPT_LEVEL=s CARGO_PROFILE_RELEASE_LTO=fat
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_DEBUG=0
export CARGO_PROFILE_RELEASE_STRIP=debuginfo CFLAGS='-Os -g0' CXXFLAGS='-Os -g0'
bash scripts/apple.sh
bash scripts/package-release.sh "$version"
archive="Artifacts/$file"
checksum=$(swift package compute-checksum "$archive")
git add Package.swift
git commit -m "Publish Alpine $version"
rclone copyto "$archive" "$remote" --immutable --checksum --progress
curl -fsSL --retry 3 --retry-all-errors "$url" -o verified.zip
if [[ "$(swift package compute-checksum verified.zip)" != "$checksum" ]]; then
    echo "CDN checksum mismatch. No tag published." >&2
    exit 1
fi
git tag "$version"
git push origin "refs/tags/$version" || {
    echo "Retry with: git push origin refs/tags/$version" >&2
    exit 1
}
echo "Published Alpine $version: $url"
