package maccli

import (
	"context"
	"encoding/hex"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"golang.org/x/mod/semver"
)

// Both tools and the app receive the same release tag. Build timestamps and
// signatures vary between builds of a release and do not imply an upgrade.
var componentVersion = "dev"

// Never execute an untrusted path on startup. Probe the installed tools as
// the desktop account, independently of the health of the reader socket.
const componentProbe = `set -eu
[ "$(id -u)" != 0 ]
trusted() {
    [ ! -L "$1" ] && [ "$(stat -f %u "$1")" = 0 ] || exit 1
    mode=$(stat -f %Lp "$1")
    acl=$(ls -lde "$1")
    [ "$((0$mode & 022))" = 0 ] && [ "$(printf '%s\n' "$acl" | wc -l)" -eq 1 ] || exit 1
}
probe() (
    path=$1
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then echo absent; exit 0; fi
    trusted "$path"
    [ -f "$path" ] && [ -x "$path" ] || exit 1
    digest=$(shasum -a 256 < "$path")
    if [ "$2" = cli ]; then
        codesign --verify --strict -R='identifier "work.ontology.clatch.cli"' "$path"
        data=$("$path" version --json)
        schema=$(printf '%s' "$data" | plutil -extract cli_schema_version raw -expect integer -o - -)
        [ "$schema" = 1 ]
        version=$(printf '%s' "$data" | plutil -extract version raw -expect string -o - -)
    elif [ "$2" = legacy ]; then
        codesign --verify --strict "$path"
        version=legacy
    else
        codesign --verify --strict -R='identifier "work.ontology.clatch.reader"' "$path"
        # Older readers reject all unknown arguments with status 1 and no output.
        version=$("$path" --version) || { [ "$?" = 1 ] && [ -z "$version" ] || exit 1; version=legacy; }
    fi
    printf '%s %s\n' "${digest%% *}" "$version"
)
cli=/usr/local/bin/clatch
if [ -e "$cli" ] || [ -L "$cli" ]; then trusted /usr/local; trusted /usr/local/bin; fi
probe "$cli" cli
dir=/Library/PrivilegedHelperTools
if [ -e "$dir" ] || [ -L "$dir" ]; then trusted /Library; trusted "$dir"; fi
reader=$dir/work.ontology.clatch.reader
if [ -e "$reader" ] || [ -L "$reader" ]; then
    probe "$reader" reader
else
    probe "$dir/org.3craft.clatch.reader" legacy
fi
`

func (h *Host) CheckComponents(ctx context.Context) client.Components {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	out, err := h.run(ctx, componentProbe, "/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "/bin/sh", "-s")
	if err != nil {
		return client.Components{Target: componentVersion, Failed: true}
	}
	return parseComponents(string(out), componentVersion)
}

func parseComponents(output, target string) client.Components {
	c := client.Components{Target: target}
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != 2 {
		c.Failed = true
		return c
	}
	candidate := "v" + strings.TrimPrefix(target, "v")
	for i, part := range []*client.Component{&c.CLI, &c.Reader} {
		if lines[i] == "absent" {
			continue
		}
		digest, version, _ := strings.Cut(lines[i], " ")
		if _, err := hex.DecodeString(digest); err != nil || len(digest) != 64 || len(version) == 0 || len(version) > 100 || strings.ContainsAny(version, " \r\t") {
			c.Failed = true
			return c
		}
		part.Version, part.SHA256 = version, digest
		current := "v" + strings.TrimPrefix(version, "v")
		// Do not guess the order of development builds or downgrade newer tools.
		part.Update = semver.IsValid(candidate) && (i == 1 && version == "legacy" ||
			semver.IsValid(current) && semver.Compare(current, candidate) < 0)
	}
	return c
}
