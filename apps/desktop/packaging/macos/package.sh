#!/bin/bash
# Sign a staged CLI or app and optionally submit it for notarization.
set -euo pipefail

if [[ $# != 4 || ( $1 != cli && $1 != reader && $1 != app && $1 != zip ) || $(uname -s) != Darwin ]]; then
    echo "Usage (macOS): package.sh cli|reader|app|zip BINARY OUTPUT_DIRECTORY VERSION" >&2
    exit 2
fi

mode=$1
binary=$2
out=$3
version=${4#v}
base=$(dirname "$0")
identity=${MACOS_SIGN_IDENTITY:-}
profile=${MACOS_NOTARY_PROFILE:-}
keychain=${MACOS_KEYCHAIN:-}
if [[ -n $profile && ( -z $identity || $identity == - ) ]]; then
    echo "Notarization requires a Developer ID Application signing identity." >&2
    exit 2
fi
case "${binary##*-}" in
    arm64) arch=arm64 ;;
    amd64) arch=x86_64 ;;
    *) echo "Unexpected macOS architecture: $binary" >&2; exit 2 ;;
esac
xcrun lipo "$binary" -verify_arch "$arch"
work=$(mktemp -d "$out/.macos.XXXXXX")
trap 'rm -rf "$work"' EXIT

if [[ -z $identity || $identity == - ]]; then
    sign_flags=(--force --sign -)
    suffix=-adhoc
    echo "Ad hoc signature only. This build is not notarized."
else
    sign_flags=(--force --options runtime --timestamp --sign "$identity")
    if [[ -n $keychain ]]; then sign_flags+=(--keychain "$keychain"); fi
    suffix=-unnotarized
fi

sign() {
    codesign "${sign_flags[@]}" --identifier "$2" "$1"
    codesign --verify --strict -R="identifier \"$2\"" "$1"
}

notarize() {
    ditto -c -k "$@" "$work/submission.zip"
    local flags=(--wait --keychain-profile "$profile" --output-format json)
    if [[ -n $keychain ]]; then flags+=(--keychain "$keychain"); fi
    xcrun notarytool submit "$work/submission.zip" "${flags[@]}" > "$work/submission.json"
    cat "$work/submission.json"
    [[ $(plutil -extract status raw -o - "$work/submission.json") == Accepted ]]
}

# The Makefile publishes the staged CLI only after signing succeeds. Apple
# accepts a ZIP for submission, but a standalone binary cannot be stapled.
if [[ $mode == cli ]]; then
    sign "$binary" work.ontology.clatch.cli
    if [[ -n $profile ]]; then notarize "$binary"; fi
    exit 0
fi

if [[ $mode == reader ]]; then
    sign "$binary" work.ontology.clatch.reader
    exit 0
fi

cli="$out/clatch-darwin-${binary##*-}"
reader="$out/clatch-reader-darwin-${binary##*-}"
xcrun lipo "$cli" -verify_arch "$arch"
xcrun lipo "$reader" -verify_arch "$arch"

# CFBundleShortVersionString accepts a dotted numeric version even for CI or prerelease builds.
version=${version%%[-+]*}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then version=0.0.0; fi
app="$work/Clatch.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Helpers"
helper="$app/Contents/Helpers/clatch-reader"
cp "$reader" "$helper"
cp "$cli" "$app/Contents/Helpers/clatch"
cp "$base/install-reader.sh" "$app/Contents/Resources/"
cp "$binary" "$app/Contents/MacOS/Clatch"
cp "$base/Info.plist" "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$version" "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"

iconset="$work/Clatch.iconset"
mkdir "$iconset"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        scale_suffix=
        if [[ $scale == 2 ]]; then scale_suffix=@2x; fi
        px=$((size * scale))
        sips -z "$px" "$px" "$base/../../assets/clatch-mark.png" \
            --out "$iconset/icon_${size}x${size}${scale_suffix}.png" >/dev/null
    done
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Clatch.icns"

menu_id=$(plutil -extract CFBundleIdentifier raw -o - "$app/Contents/Info.plist")
codesign --verify --strict -R='identifier "work.ontology.clatch.reader"' "$helper"
codesign --verify --strict -R='identifier "work.ontology.clatch.cli"' "$app/Contents/Helpers/clatch"
sign "$app" "$menu_id"
codesign --verify --strict --deep "$app"

if [[ -n $profile ]]; then
    notarize --keepParent "$app"
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    codesign --verify --strict "$app"
    suffix=
fi

if [[ $mode == zip ]]; then
    archive="$out/$(basename "$binary")$suffix.zip"
    ditto -c -k --keepParent "$app" "$work/package.zip"
    mv "$work/package.zip" "$archive"
    echo "Built $archive"
else
    # Do not merge old Swift resources or a previous signature into this bundle.
    dest="$out/${app##*/}"
    if [[ -e $dest ]]; then mv "$dest" "$work/previous.app"; fi
    if ! mv "$app" "$dest"; then
        if [[ -e $work/previous.app ]]; then mv "$work/previous.app" "$dest"; fi
        exit 1
    fi
    echo "Built $dest"
fi
