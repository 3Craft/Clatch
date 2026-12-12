#!/bin/bash
# The pinned MyGo CLI embeds the application icon, version, and DPI manifest.
# Its build writes temporary .syso files, so keep it out of the source tree.
set -euo pipefail
out=$1
version=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOWORK=off CGO_ENABLED=0

# Preserve the relative replace of clatch-gateway to avoid embedding host paths.
mkdir -p "$work/apps" "$work/bin" "$out"
ln -s "$PWD/internal" "$work/internal"
cp go.mod go.sum "$work/"
cp -R apps/desktop "$work/apps/"
cd "$work/apps/desktop"
# Compile the tool from the module selected and verified by the desktop module.
# Its packaging dependencies remain in MyGo's own module and cache.
"$GO" mod download github.com/egoist/mygo
tool_dir=$("$GO" list -m -f '{{.Dir}}' github.com/egoist/mygo)
tool="$work/bin/mygo$("$GO" env GOEXE)"
"$GO" build -C "$tool_dir" -mod=readonly -o "$tool" ./cmd/mygo

# MyGo first runs go list on the host, which may not have a desktop entry point.
GOOS=windows GOARCH=amd64 "$tool" build -skip-installer -platform windows/amd64,windows/arm64 \
    -version "$version" -o "$work/dist" packaging/windows
for arch in amd64 arm64; do
    cp "$work/dist/windows-$arch/Clatch.exe" "$out/clatch-desktop-windows-$arch.exe"
done
