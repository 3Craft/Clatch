// Package maccli adapts the installed macOS CLI to the desktop client.
// Only explicit user actions invoke the administrator prompt.
package maccli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"clatch-gateway/internal/client"
)

type Host struct {
	run func(context.Context, string, string, ...string) ([]byte, error)
}

var _ client.Mac = (*Host)(nil)

// This check belongs inside the authorized shell, ahead of every invocation.
// Do not trust a PATH lookup or a path checked earlier by the GUI process.
// Read ACLs separately so an ls failure cannot be hidden by a successful wc.
const preflight = `set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
for p in /usr/local /usr/local/bin /usr/local/bin/clatch; do
  [ -e "$p" ] || { echo "Missing $p" >&2; exit 1; }
  owner=$(/usr/bin/stat -f %u "$p")
  mode=$(/usr/bin/stat -f %Lp "$p")
  acl=$(/bin/ls -lde "$p")
  lines=$(printf '%s\n' "$acl" | /usr/bin/wc -l)
  if [ -L "$p" ] || [ "$owner" != 0 ] || [ "$((0$mode & 022))" -ne 0 ] || [ "$lines" -ne 1 ]; then
    echo "Requires a root-owned CLI and directories without symlinks, write grants or ACLs: $p" >&2
    exit 1
  fi
done
cli=/usr/local/bin/clatch
[ -f "$cli" ] && [ -x "$cli" ] || { echo "Not an executable file: $cli" >&2; exit 1; }
version=$("$cli" version --json)
if ! schema=$(printf '%s' "$version" | /usr/bin/plutil -extract cli_schema_version raw -expect integer -o - -) || [ "$schema" != 1 ]; then
  echo "Incompatible Clatch CLI. Expected cli_schema_version 1." >&2
  exit 1
fi
`

type request struct {
	action   string
	cidr     string
	duration time.Duration
}

// Render only fixed commands. The two variable arguments are reconstructed
// from a parsed prefix and a positive whole number of minutes, respectively.
func (r request) command() (string, error) {
	const status = `exec "$cli" status --json`
	switch r.action {
	case "status":
		return status, nil
	case "resume":
		return `"$cli" resume >/dev/null` + "\n" + status, nil
	case "pause":
		if r.duration <= 0 || r.duration%time.Minute != 0 {
			return "", client.ErrMinutes
		}
		return fmt.Sprintf(`exec "$cli" pause --for %dm --json`, r.duration/time.Minute), nil
	case "show":
		return `exec "$cli" whitelist show --all --json`, nil
	case "add", "remove":
		network, err := client.CanonicalIPv4(r.cidr)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf(`exec "$cli" whitelist %s %s --apply --json`, r.action, network), nil
	default:
		return "", errors.New("unsupported macOS desktop action")
	}
}

func (h *Host) authorized(ctx context.Context, r request) ([]byte, error) {
	command, err := r.command()
	if err != nil {
		return nil, err
	}
	// Pass the script through stdin. Authorize only this request, including
	// the status read after resume. Never retry a timed-out mutation.
	script := `try
  return do shell script ` + strconv.Quote(preflight+command) + ` with administrator privileges without altering line endings
on error msg number n
  if n is -128 or n is -60006 then return "clatch.cancelled"
  error msg number n
end try
`
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	data, err := h.run(ctx, script, "/usr/bin/osascript", "-")
	if err != nil {
		return nil, err
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("clatch.cancelled")) {
		return nil, client.ErrCancelled
	}
	return data, nil
}

func (h *Host) Status(ctx context.Context) (client.Status, error) {
	return h.readStatus(ctx, request{action: "status"})
}

func (h *Host) Pause(ctx context.Context, duration time.Duration) (client.Status, error) {
	return h.readStatus(ctx, request{action: "pause", duration: duration})
}

func (h *Host) Resume(ctx context.Context) (client.Status, error) {
	return h.readStatus(ctx, request{action: "resume"})
}

func (h *Host) List(ctx context.Context) (client.Whitelist, error) {
	return h.whitelist(ctx, request{action: "show"})
}

func (h *Host) Add(ctx context.Context, cidr string) (client.Whitelist, error) {
	return h.whitelist(ctx, request{action: "add", cidr: cidr})
}

func (h *Host) Remove(ctx context.Context, cidr string) (client.Whitelist, error) {
	return h.whitelist(ctx, request{action: "remove", cidr: cidr})
}
