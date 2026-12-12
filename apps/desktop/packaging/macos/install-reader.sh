#!/bin/bash
# Run as the desktop user from the verified ClatchMenu.app. Pin the helper
# bytes before the prompt and verify the root-owned copy before activating it.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [[ $EUID == 0 || $# -gt 1 || ( $# == 1 && $1 != --uninstall ) ]]; then
    echo "Usage: bash install-reader.sh [--uninstall] (run as the desktop account without sudo)" >&2
    exit 2
fi
action=install
prompt="Clatch · 安装本机只读查询服务 / Install local read-only service"
if [[ ${1:-} == --uninstall ]]; then
    action=uninstall
    prompt="Clatch · 卸载本机只读查询服务 / Uninstall local read-only service"
fi
app=$(cd "$(dirname "$0")/../.." && pwd -P)
helper="$app/Contents/Helpers/clatch-reader"
codesign --verify --strict --deep "$app"
digest=$(shasum -a 256 < "$helper")
digest=${digest%% *}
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
case "$action" in install|uninstall) ;; *) exit 2 ;; esac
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
    rm -f "$stage/helper" "$stage/reader.plist" "$stage/previous" "$stage/retired" "$stage/retired.plist"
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
    echo "Clatch reader is uninstalled for UID $uid"
    exit 0
fi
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
committed=yes
echo "Installed Clatch reader for UID $uid"
ROOT
/usr/bin/osascript - "$program" "$helper" "$digest" "$EUID" "$action" "$prompt" <<'APPLESCRIPT'
on run argv
    set cmd to "/bin/sh -c " & quoted form of item 1 of argv & " reader " & quoted form of item 2 of argv & " " & quoted form of item 3 of argv & " " & quoted form of item 4 of argv & " " & quoted form of item 5 of argv
    with timeout of 240 seconds
        return do shell script cmd with administrator privileges with prompt (item 6 of argv)
    end timeout
end run
APPLESCRIPT
