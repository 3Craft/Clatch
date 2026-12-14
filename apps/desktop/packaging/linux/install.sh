#!/bin/bash
# Install the graphical client, its pkexec helper and a private CLI for first
# setup. Never replace the managed gateway CLI or change protection here.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
cd -- "$(dirname -- "$0")"

fail() { echo "$*" >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || fail "Usage: $0 [--check]"
for file in ARCH clatch-desktop clatch-desktop-helper clatch-installer clatch-desktop.desktop clatch-desktop.png; do
    [[ -s $file && -f $file && ! -L $file ]] || fail "Invalid package file: $file"
done
case "$(uname -s)-$(uname -m)-$(<ARCH)" in
    Linux-x86_64-amd64|Linux-aarch64-arm64) ;;
    *) fail "Use the matching Linux desktop package for this machine." ;;
esac

# Check each ancestor before walking further. Never follow a link or make
# an existing shared directory less restrictive just to install the app.
trusted() {
    local mode
    [[ ! -L $1 && $(stat -c %u -- "$1") == 0 ]] || fail "Expected a root-owned path without symlinks: $1"
    mode=$(stat -c %a -- "$1")
    (( (8#$mode & 022) == 0 )) || fail "Group or other users can write to $1"
}

[[ -d /run/systemd/system ]] || fail "Clatch gateway management requires a systemd host."
for path in / /usr /usr/bin /usr/local; do
    [[ -d $path ]] || fail "Missing system directory: $path"
    trusted "$path"
done
if [[ -e /usr/local/sbin || -L /usr/local/sbin ]]; then
    [[ -d /usr/local/sbin ]] || fail "Expected a directory: /usr/local/sbin"
    trusted /usr/local/sbin
fi
cli=/usr/local/sbin/clatch
if [[ -e $cli || -L $cli ]]; then
    [[ -f $cli && -x $cli ]] || fail "Expected an executable Clatch gateway CLI at $cli."
    trusted "$cli"
fi
[[ -f /usr/bin/pkexec && -x /usr/bin/pkexec ]] || fail "Install pkexec and a desktop polkit authentication agent."
trusted /usr/bin/pkexec
if command -v dpkg-query >/dev/null; then
    gtk=$(dpkg-query -W -f='${db:Status-Status} ${Version}' libgtk-4-1 2>/dev/null || true)
    if [[ $gtk != installed\ * ]] || ! dpkg --compare-versions "${gtk#* }" ge 4.14; then
        fail "Install GTK 4.14 or newer (libgtk-4-1)."
    fi
else
    echo "Requires GTK 4.14 or newer. Verify the version with your distribution's package manager."
fi

base=/usr/local
icons=share/icons/hicolor/96x96
dirs=(bin libexec share share/applications share/icons share/icons/hicolor "$icons" "$icons/apps")
for dir in "${dirs[@]}"; do
    path=$base/$dir
    if [[ -e $path || -L $path ]]; then
        [[ -d $path ]] || fail "Expected a directory: $path"
        trusted "$path"
    fi
done
if [[ ${1:-} == --check ]]; then
    echo "Desktop installation checks passed. No files changed."
    exit 0
fi
(( EUID == 0 )) || fail "Run sudo ./install.sh to install. Run the app as a desktop user."
for dir in "${dirs[@]}"; do
    [[ -d $base/$dir ]] || install -d -o root -g root -m 0755 "$base/$dir"
done

# Stage on the destination filesystem so replacing a running binary is safe.
copy_file() {
    local file=$1 dir=$base/$2 mode=$3
    temp=$(mktemp "$dir/.$file.XXXXXX")
    install -o root -g root -m "$mode" "$file" "$temp"
    mv -fT -- "$temp" "$dir/$file"
    temp=
}
temp=
trap 'if [[ -n $temp ]]; then rm -f -- "$temp"; fi' EXIT
copy_file clatch-installer libexec 0755
copy_file clatch-desktop-helper libexec 0755
copy_file clatch-desktop bin 0755
copy_file clatch-desktop.png "$icons/apps" 0644
copy_file clatch-desktop.desktop share/applications 0644
echo "Installed Clatch. Launch clatch-desktop as your regular desktop user."
