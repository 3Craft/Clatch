#!/bin/bash
# Upgrade an existing guard from a trusted checkout as the desktop user.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

fail() { echo "$*" >&2; exit 1; }
[[ $# == 2 && ( $1 == plan || $1 == apply ) ]] || fail "Usage: upgrade-local.sh plan|apply CLI"
[[ $(uname -s) == Darwin && $EUID != 0 ]] || fail "Run as the macOS desktop user without sudo."
action=$1
candidate=$2
app=$(dirname "$candidate")/Clatch.app
cli=/usr/local/bin/clatch
config=/etc/clatch/config.json
dest=$HOME/Applications/Clatch.app
legacy=$HOME/Applications/ClatchMenu.app

# The menu and the launchd job both require this exact trusted CLI path.
[[ -f $config && -f $cli && -x $cli ]] || fail "Set up the Mac guard first (docs/guide.md#macos)."
for path in /usr/local /usr/local/bin "$cli"; do
    owner=$(stat -f %u "$path")
    mode=$(stat -f %Lp "$path")
    acl=$(ls -lde "$path")
    [[ ! -L $path && $owner == 0 && $((0$mode & 022)) == 0 && $acl != *$'\n'* ]] ||
        fail "Unsafe CLI path (owner, permissions, ACL or symlink): $path"
done
# Upgrade the old name only when it is the sole installed copy. On failure
# restore the original path, including the name used by an older login item.
installed=$dest
if [[ ! -e $dest && ! -L $dest && ( -e $legacy || -L $legacy ) ]]; then
    installed=$legacy
fi
[[ ! -L $installed ]] || fail "Refusing to replace symlink: $installed"
if [[ -e $installed ]]; then
    id=$(plutil -extract CFBundleIdentifier raw -o - "$installed/Contents/Info.plist")
    [[ $id == work.ontology.clatch.menu || $id == org.3craft.clatch.menu ]] ||
        fail "Another app occupies $installed"
fi
# Match both desktop executable names, but not the lowercase clatch CLI.
if pgrep -x -u "$EUID" 'Clatch(Menu)?' >/dev/null; then
    echo "Quit Clatch or ClatchMenu before upgrading. Quitting does not change protection."
    [[ $action == plan ]] || exit 1
elif [[ $? != 1 ]]; then
    fail "Could not check whether Clatch is running."
fi

# Verify the private copies we will use during authorization. Keep the old
# bundle in place until both the CLI and the reader have finished updating.
cleanup() {
    if [[ -e $stage/previous.app && ! -e $dest ]]; then
        mv "$stage/previous.app" "$installed" || { echo "Recover the previous app from $stage" >&2; return 1; }
    fi
    rm -rf "$stage"
}
if [[ $action == apply ]]; then
    mkdir -p "$HOME/Applications"
    stage=$(mktemp -d "$HOME/Applications/.clatch.XXXXXX")
    trap cleanup EXIT
    cp "$candidate" "$stage/clatch"
    ditto "$app" "$stage/Clatch.app"
    candidate=$stage/clatch
    app=$stage/Clatch.app
fi

codesign --verify --strict -R='identifier "work.ontology.clatch.cli"' "$candidate"
codesign --verify --strict --deep -R='identifier "work.ontology.clatch.menu"' "$app"
codesign --verify --strict -R='identifier "work.ontology.clatch.reader"' "$app/Contents/Helpers/clatch-reader"
[[ -f $app/Contents/Resources/install-reader.sh ]] || fail "Missing reader installer."
for binary in "$cli" "$candidate"; do
    schema=$("$binary" version --json | plutil -extract cli_schema_version raw -expect integer -o - -)
    [[ $schema == 1 ]] || fail "Incompatible CLI: $binary"
done
printf 'Installed: '
"$cli" version
printf 'Local build: '
"$candidate" version
if [[ $installed == "$legacy" ]]; then
    echo "Replace $legacy with $dest."
fi
echo "Upgrade $cli with guard checks, update Clatch Sentinel for UID $EUID and open $dest."
if [[ $action == plan ]]; then
    echo "Preview only. Run make macos-upgrade to install."
    exit 0
fi

# Explicit config makes a missing or invalid guard a hard error. The installed
# CLI owns its backup and rollback. The reader has its own authorization flow.
sudo "$cli" upgrade --from "$candidate" --config "$config"
if ! bash "$app/Contents/Resources/install-reader.sh"; then
    fail "CLI upgrade completed. Menu unchanged. Resolve the Clatch Sentinel error and rerun make macos-upgrade."
fi
if [[ -e $installed ]]; then mv "$installed" "$stage/previous.app"; fi
mv "$app" "$dest"
"$cli" version
open "$dest"
