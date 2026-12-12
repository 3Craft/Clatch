#!/bin/bash
# Stage a clean app, sign it, optionally notarize it, then publish the final bytes.
set -euo pipefail

if [[ $# != 4 || ( $1 != app && $1 != zip ) || $(uname -s) != Darwin ]]; then
    echo "Usage (macOS): package.sh app|zip BINARY OUTPUT_DIRECTORY VERSION" >&2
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
xcrun lipo -verify_arch "$arch" "$binary"

# CFBundleShortVersionString accepts a dotted numeric version even for CI or prerelease builds.
version=${version%%[-+]*}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then version=0.0.0; fi
work=$(mktemp -d "$out/.macos.XXXXXX")
trap 'rm -rf "$work"' EXIT
app="$work/ClatchMenu.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$binary" "$app/Contents/MacOS/ClatchMenu"
cp "$base/Info.plist" "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$version" "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"

iconset="$work/ClatchMenu.iconset"
mkdir "$iconset"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=
        if [[ $scale == 2 ]]; then suffix=@2x; fi
        px=$((size * scale))
        sips -z "$px" "$px" "$base/../../assets/clatch-mark.png" \
            --out "$iconset/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/ClatchMenu.icns"

if [[ -z $identity || $identity == - ]]; then
    codesign --force --sign - "$app"
    suffix=-adhoc
    echo "Ad hoc signature only. This build is not notarized."
else
    set -- --force --options runtime --timestamp --sign "$identity"
    if [[ -n $keychain ]]; then set -- "$@" --keychain "$keychain"; fi
    codesign "$@" "$app"
    suffix=-unnotarized
fi
codesign --verify --strict "$app"

if [[ -n $profile ]]; then
    ditto -c -k --keepParent "$app" "$work/submission.zip"
    set -- --wait --keychain-profile "$profile" --output-format json
    if [[ -n $keychain ]]; then set -- "$@" --keychain "$keychain"; fi
    xcrun notarytool submit "$work/submission.zip" "$@" > "$work/submission.json"
    cat "$work/submission.json"
    [[ $(plutil -extract status raw -o - "$work/submission.json") == Accepted ]]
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
    dest="$out/ClatchMenu.app"
    if [[ -e $dest ]]; then mv "$dest" "$work/previous.app"; fi
    if ! mv "$app" "$dest"; then
        if [[ -e $work/previous.app ]]; then mv "$work/previous.app" "$dest"; fi
        exit 1
    fi
    echo "Built $dest"
fi
