#!/bin/bash
# The app supplies build-time hashes when installing both components. Manual
# reader maintenance remains independent of the installed CLI.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [[ $EUID == 0 ]]; then
    echo "Run as the desktop account without sudo." >&2
    exit 2
fi
action=install
cli=
cli_digest=
expected_cli=
expected_reader=
if [[ $# == 6 && $1 == --components ]]; then
    action=components
    app=$2
    digest=$3
    cli_digest=$4
    expected_cli=$5
    expected_reader=$6
    for expected in "$expected_cli" "$expected_reader"; do
        [[ $expected == absent || $expected == keep || $expected =~ ^[0-9a-f]{64}$ ]]
    done
    cli="$app/Contents/Helpers/clatch"
    prompt="Clatch · 安装 CLI 和 Clatch Sentinel（哨兵） / Install CLI and Clatch Sentinel"
    if [[ $expected_cli =~ ^[0-9a-f]{64}$ || $expected_reader =~ ^[0-9a-f]{64}$ ]]; then
        prompt="Clatch · 更新本机组件 / Update local components"
    fi
elif [[ $# == 0 || ( $# == 1 && $1 == --uninstall ) ]]; then
    app=$(cd "$(dirname "$0")/../.." && pwd -P)
    prompt="Clatch · 安装 Clatch Sentinel（哨兵） / Install Clatch Sentinel"
    if [[ ${1:-} == --uninstall ]]; then
        action=uninstall
        prompt="Clatch · 卸载 Clatch Sentinel（哨兵） / Uninstall Clatch Sentinel"
    fi
else
    echo "Usage: bash install-reader.sh [--uninstall] (run as the desktop account without sudo)" >&2
    exit 2
fi
helper="$app/Contents/Helpers/clatch-reader"
codesign --verify --strict --deep "$app"
actual=$(shasum -a 256 < "$helper")
if [[ $action == components ]]; then
    [[ ${actual%% *} == "$digest" && $cli_digest =~ ^[0-9a-f]{64}$ ]]
    actual=$(shasum -a 256 < "$cli")
    [[ ${actual%% *} == "$cli_digest" ]]
else
    digest=${actual%% *}
fi
[[ $digest =~ ^[0-9a-f]{64}$ ]]

# Pass the program as data to AppleScript. The source path is a separately
# quoted positional argument and is never executed with administrator rights.
IFS= read -r -d '' program <<'ROOT' || :
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
src=$1
sha=$2
uid=$3
action=${4:-install}
case "$action" in install|uninstall|components) ;; *) exit 2 ;; esac
case "$uid" in ''|0|*[!0-9]*) exit 2 ;; esac
label=work.ontology.clatch.reader
legacy=org.3craft.clatch.reader
dir=/Library/PrivilegedHelperTools
jobs=/Library/LaunchDaemons
run=/private/var/run
bin=$dir/$label
job=$jobs/$label.plist
fail() { echo "$*" >&2; exit 1; }
trusted() {
    [ ! -L "$1" ] && [ "$(stat -f %u "$1")" = 0 ] || fail "Unsafe path: $1"
    mode=$(stat -f %Lp "$1") || fail "Could not read permissions: $1"
    acl=$(ls -lde "$1") || fail "Could not read ACLs: $1"
    [ "$((0$mode & 022))" = 0 ] && [ "$(printf '%s\n' "$acl" | wc -l)" -eq 1 ] ||
        fail "Unsafe permissions: $1"
}
trusted /Library
[ -d "$dir" ] || install -d -o root -g wheel -m 0755 "$dir"
trusted "$dir"
trusted "$jobs"

# Compare each job with the complete template for this account. In particular,
# a different UID, socket path, executable or program argument is a conflict.
render() (
    label=$1
    bin=$dir/$label
    sock=$run/$label.sock
    cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array><string>$bin</string><string>$uid</string></array>
  <key>inetdCompatibility</key><dict><key>Wait</key><true/></dict>
  <key>Sockets</key><dict><key>Reader</key><dict>
    <key>SockPathName</key><string>$sock</string>
    <key>SockType</key><string>stream</string>
    <key>SockPathOwner</key><integer>$uid</integer>
    <key>SockPathMode</key><integer>384</integer>
  </dict></dict>
</dict></plist>
PLIST
)
verify_helper() {
    codesign --verify --strict "$1" || fail "Invalid helper signature: $1"
    identifier=$(codesign -dv "$1" 2>&1 | sed -n 's/^Identifier=//p')
    if [ "$2" = "$legacy" ]; then
        # codesign derived the old standalone helper ID from its file and UUID.
        printf '%s\n' "$identifier" | grep -Eq '^clatch-reader(-[[:xdigit:]]{40})?$' ||
            fail "Unexpected legacy helper: $1"
    else
        [ "$identifier" = "$label" ] || fail "Unexpected helper: $1"
    fi
}
socket_id() {
    [ ! -L "$1" ] && [ -S "$1" ] && [ "$(stat -f %u "$1")" = "$uid" ] &&
        [ "$(stat -f %Lp "$1")" = 600 ] || fail "Unexpected reader socket: $1"
    stat -f '%d:%i' "$1"
}
inspect() (
    name=$1
    file=$dir/$name
    plist=$jobs/$name.plist
    socket=$run/$name.sock
    state=unloaded
    if launchctl print "system/$name" >/dev/null 2>&1; then
        state=loaded
    else
        [ "$?" = 113 ] || fail "Could not check $name"
    fi
    for path in "$file" "$plist" "$socket"; do
        [ ! -L "$path" ] || fail "Unexpected symlink: $path"
    done
    if [ ! -e "$file" ] && [ ! -e "$plist" ] && [ ! -e "$socket" ] && [ "$state" = unloaded ]; then
        echo absent
        exit 0
    fi
    [ -f "$file" ] && [ -x "$file" ] && [ -f "$plist" ] || fail "Incomplete installation: $name"
    trusted "$file"
    trusted "$plist"
    render "$name" | cmp -s "$plist" - || fail "Different reader installation: $name"
    verify_helper "$file" "$name"
    id=
    if [ "$state" = loaded ] || [ -e "$socket" ]; then
        id=$(socket_id "$socket") || exit 1
    fi
    echo "$state:$id"
)

# launchctl can leave a socket behind. Only remove the verified device/inode
# of a retired job. For a previously unloaded job, rule out a live listener.
clear_socket() (
    name=$1
    prior=$2
    socket=$run/$name.sock
    if launchctl print "system/$name" >/dev/null 2>&1; then
        fail "Reader is still loaded: $name"
    else
        [ "$?" = 113 ] || fail "Could not confirm retirement of $name"
    fi
    [ ! -L "$socket" ] || fail "Unexpected symlink: $socket"
    [ -e "$socket" ] || exit 0
    expected=${prior#*:}
    [ -n "$expected" ] && [ "$(socket_id "$socket")" = "$expected" ] || fail "Reader socket changed: $socket"
    if [ "${prior%%:*}" = unloaded ]; then
        sudo -n -u "#$uid" -- "$bin" --check-stale "$name" || fail "Unclaimed reader socket: $socket"
        [ "$(socket_id "$socket")" = "$expected" ] || fail "Reader socket changed: $socket"
    fi
    rm "$socket"
)

# Serialize updates and keep rollback files inside a root-only directory.
# Only a verified, same-account installation can reach the mutation phase.
stage=$dir/.$label.install
mkdir "$stage" || fail "Another installation or unresolved rollback exists: $stage"
phase=initial
active=
retiring=
committed=no
cli=/usr/local/bin/clatch
upgrade_cli=no
keep_reader=no
# Bind the authorized operation to the installed bytes shown in the app.
check_expected() {
    case "$2" in
        absent) [ ! -e "$1" ] && [ ! -L "$1" ] || fail "Component changed: $1" ;;
        keep) [ -f "$1" ] || fail "Component changed: $1" ;;
        *)
            actual=$(shasum -a 256 < "$1") || fail "Component changed: $1"
            [ "${actual%% *}" = "$2" ] || fail "Component changed: $1" ;;
    esac
}
ensure_loaded() {
    if launchctl print "system/$1" >/dev/null 2>&1; then return 0; fi
    clear_socket "$1" "$2" || return 1
    launchctl bootstrap system "$jobs/$1.plist"
}
retire() {
    [ "$(inspect "$1")" = "$2" ] || fail "Reader installation changed: $1"
    prior_state=$2
    retiring=$1
    if [ "${prior_state%%:*}" = loaded ]; then launchctl bootout system "$jobs/$retiring.plist"; fi
    clear_socket "$retiring" "$prior_state"
    mv "$jobs/$retiring.plist" "$stage/retired.plist"
    mv "$dir/$retiring" "$stage/retired"
}
recover() {
    # Never remove a pre-existing CLI or a replacement from another installer.
    if [ -f "$stage/cli" ] && [ "$cli" -ef "$stage/cli" ]; then
        rm "$cli" || return 1
    fi
    if [ -n "$retiring" ]; then
        if [ -f "$stage/retired" ]; then mv "$stage/retired" "$dir/$retiring" || return 1; fi
        if [ -f "$stage/retired.plist" ]; then mv "$stage/retired.plist" "$jobs/$retiring.plist" || return 1; fi
        if [ "${prior_state%%:*}" = loaded ]; then ensure_loaded "$retiring" "$prior_state" || return 1; fi
    fi
    # A launchctl error can occur after the service has already changed.
    if [ "$phase" = stopping ]; then
        ensure_loaded "$label" "$before_new" || return 1
    elif [ "$phase" != initial ]; then
        if [ "$phase" = starting ]; then
            current=$(inspect "$label") || return 1
            [ -z "$active" ] || [ "$current" = "$active" ] || return 1
            if [ "${current%%:*}" = loaded ]; then
                launchctl bootout system "$job" || return 1
            fi
            clear_socket "$label" "$current" || return 1
        fi
        if [ "$before_new" = absent ]; then
            if [ "$job" -ef "$stage/reader.plist" ]; then rm "$job" || return 1; fi
            if [ "$bin" -ef "$stage/helper" ]; then rm "$bin" || return 1; fi
        else
            mv -f "$stage/previous" "$bin" || return 1
            if [ "${before_new%%:*}" = loaded ]; then launchctl bootstrap system "$job" || return 1; fi
        fi
    fi
}
cleanup() {
    if [ "$committed" != yes ] && ! recover; then
        echo "Reader recovery incomplete, preserved backup: $stage" >&2
        return 1
    fi
    rm -f "$stage/cli" "$stage/helper" "$stage/reader.plist" "$stage/previous" "$stage/retired" "$stage/retired.plist"
    rmdir "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
install -o root -g wheel -m 0755 "$src" "$stage/helper"
actual=$(shasum -a 256 < "$stage/helper")
[ "${actual%% *}" = "$sha" ] || fail "Helper changed during installation"
verify_helper "$stage/helper" "$label"
render "$label" > "$stage/reader.plist"
plutil -lint "$stage/reader.plist"
chmod 0644 "$stage/reader.plist"

before_old=$(inspect "$legacy")
before_new=$(inspect "$label")
if [ "$action" = uninstall ]; then
    [ "$before_old" = absent ] || fail "Review the legacy reader installation before uninstalling"
    if [ "$before_new" != absent ]; then retire "$label" "$before_new"; fi
    committed=yes
    echo "Clatch Sentinel is uninstalled for UID $uid"
    exit 0
fi
if [ "$action" = components ]; then
    expected_cli=$7
    expected_reader=$8
    installed_reader=$bin
    if [ "$before_new" = absent ] && [ "$before_old" != absent ]; then installed_reader=$dir/$legacy; fi
    check_expected "$installed_reader" "$expected_reader"
    if [ "$expected_reader" = keep ]; then keep_reader=yes; fi
    trusted /usr
    for path in /usr/local /usr/local/bin; do
        if [ ! -e "$path" ] && [ ! -L "$path" ]; then
            install -d -o root -g wheel -m 0755 "$path"
        fi
        [ -d "$path" ] || fail "Unsafe path: $path"
        trusted "$path"
    done
    if [ "$expected_cli" != absent ]; then
        trusted "$cli"
        [ -f "$cli" ] || fail "Incompatible CLI: $cli"
    fi
    check_expected "$cli" "$expected_cli"
    if [ "$expected_cli" != keep ]; then
        install -o root -g wheel -m 0755 "$5" "$stage/cli"
        actual=$(shasum -a 256 < "$stage/cli")
        [ "${actual%% *}" = "$6" ] || fail "CLI changed during installation"
        codesign --verify --strict -R='identifier "work.ontology.clatch.cli"' "$stage/cli" || fail "Invalid bundled CLI"
        if [ "$expected_cli" = absent ]; then
            ln "$stage/cli" "$cli"
        else
            upgrade_cli=yes
        fi
    fi
    trusted "$cli"
    [ -f "$cli" ] && [ -x "$cli" ] || fail "Incompatible CLI: $cli"
    codesign --verify --strict -R='identifier "work.ontology.clatch.cli"' "$cli" || fail "Incompatible CLI: $cli"
    version=$(sudo -n -u "#$uid" -- "$cli" version --json) || fail "Incompatible CLI: $cli"
    schema=$(printf '%s' "$version" | plutil -extract cli_schema_version raw -expect integer -o - -) || fail "Incompatible CLI: $cli"
    [ "$schema" = 1 ] || fail "Incompatible CLI: $cli"
fi
if [ "$keep_reader" = yes ]; then
    [ "$before_new" != absent ] || fail "Different reader installation: $label"
    ensure_loaded "$label" "$before_new" || fail "Reader is unavailable: $label"
    sudo -n -u "#$uid" -- "$bin" --check || fail "Existing reader did not return status"
else
    if [ "$before_new" != absent ]; then
        cp -p "$bin" "$stage/previous"
        if [ "${before_new%%:*}" = loaded ]; then
            phase=stopping
            launchctl bootout system "$job"
            clear_socket "$label" "$before_new"
        fi
    fi
    phase=publishing
    if [ "$before_new" = absent ]; then
        # Never overwrite a file that appeared after inspection.
        ln "$stage/helper" "$bin"
        ln "$stage/reader.plist" "$job"
    else
        mv -f "$stage/helper" "$bin"
        if [ "${before_new%%:*}" = unloaded ]; then clear_socket "$label" "$before_new"; fi
    fi
    phase=starting
    launchctl bootstrap system "$job"
    active=$(inspect "$label")
    [ "${active%%:*}" = loaded ] || fail "Reader did not load: $label"
    # Test through the real desktop protocol, never as root. The probe accepts
    # only the new socket and validates the server UID before sending status.
    sudo -n -u "#$uid" -- "$bin" --check || fail "New reader did not return status for UID $uid"

    if [ "$before_old" != absent ]; then retire "$legacy" "$before_old"; fi
fi

# Upgrade last. The pinned CLI owns the guard lock, backup, atomic replacement
# and post-upgrade verification. A refusal also rolls back the reader above.
if [ "$upgrade_cli" = yes ]; then
    check_expected "$cli" "$expected_cli"
    backup=$(mktemp -d /private/var/tmp/clatch-upgrade.XXXXXXXX)
    set -- upgrade --from "$stage/cli" --target "$cli" --backup-dir "$backup"
    if [ -e /etc/clatch/config.json ] || [ -L /etc/clatch/config.json ]; then
        set -- "$@" --config /etc/clatch/config.json
    fi
    "$stage/cli" "$@" || fail "CLI upgrade failed"
fi
committed=yes
echo "Installed Clatch Sentinel for UID $uid"
ROOT
# Keep Clatch as the calling app in the system authorization dialog.
exec /usr/bin/osascript - "$program" "$helper" "$digest" "$EUID" "$action" "$cli" "$cli_digest" "$expected_cli" "$expected_reader" "$prompt" <<'APPLESCRIPT'
on run argv
    set cmd to "/bin/sh -c " & quoted form of item 1 of argv & " reader"
    repeat with i from 2 to 9
        set cmd to cmd & " " & quoted form of item i of argv
    end repeat
    with timeout of 240 seconds
        try
            return do shell script cmd with administrator privileges with prompt (item 10 of argv)
        on error msg number n
            if item 5 of argv is "components" and (n is -128 or n is -60006) then return "clatch.cancelled"
            error msg number n
        end try
    end timeout
end run
APPLESCRIPT
