#!/bin/bash
# Only the repository's tag workflow may package a release on the dedicated Mac.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == self-hosted &&
   ${GITHUB_REPOSITORY:-} == 3Craft/Clatch && ${GITHUB_EVENT_NAME:-} == push &&
   ${GITHUB_REF:-} == refs/tags/v* ]] || {
    echo "For local builds use make macos-packages." >&2
    exit 2
}

# Never pick up a persistent runner's keychain or local notary profile.
unset MACOS_KEYCHAIN MACOS_NOTARY_PROFILE

if [[ -z $MACOS_CERTIFICATE_P12_BASE64$MACOS_CERTIFICATE_PASSWORD$MACOS_SIGN_IDENTITY$MACOS_APPLE_ID$MACOS_APP_PASSWORD$MACOS_TEAM_ID ]]; then
    echo "::notice::No macOS signing secrets. Publishing ad hoc CLI binaries and labelled archives without Apple notarization."
    make darwin macos-packages VERSION="$GITHUB_REF_NAME" COMMIT="${GITHUB_SHA::7}"
    echo 'notarized=false' >> "$GITHUB_OUTPUT"
    exit 0
fi

: "${MACOS_CERTIFICATE_P12_BASE64:?Missing Developer ID Application certificate}"
: "${MACOS_CERTIFICATE_PASSWORD:?Missing certificate password}"
: "${MACOS_SIGN_IDENTITY:?Missing Developer ID Application signing identity}"
: "${MACOS_APPLE_ID:?Missing notarization Apple ID}"
: "${MACOS_APP_PASSWORD:?Missing app-specific password}"
: "${MACOS_TEAM_ID:?Missing Developer Team ID}"

umask 077
work=$(mktemp -d "$RUNNER_TEMP/clatch.XXXXXX")
export MACOS_KEYCHAIN="$work/signing.keychain-db"
export MACOS_NOTARY_PROFILE=clatch-notary
cleanup() {
    if [[ -f $MACOS_KEYCHAIN ]]; then security delete-keychain "$MACOS_KEYCHAIN"; fi
    rm -rf "$work"
}
trap cleanup EXIT
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$MACOS_KEYCHAIN"
security set-keychain-settings -lut 21600 "$MACOS_KEYCHAIN"
security unlock-keychain -p "$password" "$MACOS_KEYCHAIN"
printf '%s' "$MACOS_CERTIFICATE_P12_BASE64" | base64 --decode > "$work/developer.p12"
security import "$work/developer.p12" -P "$MACOS_CERTIFICATE_PASSWORD" -T /usr/bin/codesign -t cert -f pkcs12 -k "$MACOS_KEYCHAIN"
security set-key-partition-list -S apple-tool:,apple: -k "$password" "$MACOS_KEYCHAIN"
xcrun notarytool store-credentials "$MACOS_NOTARY_PROFILE" --keychain "$MACOS_KEYCHAIN" \
    --apple-id "$MACOS_APPLE_ID" --password "$MACOS_APP_PASSWORD" --team-id "$MACOS_TEAM_ID"

unset MACOS_CERTIFICATE_P12_BASE64 MACOS_CERTIFICATE_PASSWORD MACOS_APPLE_ID MACOS_APP_PASSWORD MACOS_TEAM_ID
umask 022
make darwin macos-packages VERSION="$GITHUB_REF_NAME" COMMIT="${GITHUB_SHA::7}"
echo 'notarized=true' >> "$GITHUB_OUTPUT"
