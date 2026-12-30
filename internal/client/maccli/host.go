// Package maccli adapts the installed macOS CLI to the desktop client.
// Reads use a local, read-only service. Only changes can request authorization.
package maccli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
)

type Host struct {
	setupMu    sync.Mutex
	lookup     policy.NodeLookup
	flClashTUN func() (bool, error)
	preview    *installPreview
	query      func(context.Context, string) (reply, error)
	run        func(context.Context, string, string, ...string) ([]byte, error)
	touchID    func(context.Context, string) ([]byte, error)
	httpClient *http.Client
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
	action                         string
	cidr                           string
	proxyIPs                       []string
	flClash                        bool
	deadline, planSHA256           string
	duration                       time.Duration
	geoIPPath, sha256, stateSHA256 string
}

// Render only fixed commands. Validate every variable argument before any
// authorization prompt, including the generated path and pinned digest.
func (r request) command() (string, error) {
	const status = `exec "$cli" status --json`
	switch r.action {
	case "start-trial", "keep-trial", "rollback-trial":
		return r.trialCommand()
	case "enable-pflog":
		return `if ! /sbin/ifconfig pflog0 >/dev/null 2>&1; then /sbin/ifconfig pflog0 create; fi
exec /sbin/ifconfig pflog0 up`, nil
	case "enable-watch", "disable-watch":
		return `"$cli" install ` + r.action + " >/dev/null\n" + status, nil
	case "resume":
		return `"$cli" resume >/dev/null` + "\n" + status, nil
	case "pause":
		if r.duration <= 0 || r.duration%time.Minute != 0 {
			return "", client.ErrMinutes
		}
		return fmt.Sprintf(`exec "$cli" pause --for %dm --json`, r.duration/time.Minute), nil
	case "follow", "unfollow":
		if !policy.ValidNodeDomain(r.cidr) {
			return "", client.ErrInput
		}
		return fmt.Sprintf(`exec "$cli" whitelist %s %s --apply --json`, r.action, r.cidr), nil
	case "repair-rules":
		return `"$cli" reload >/dev/null` + "\n" + status, nil
	case "refresh-geoip":
		return geoIPCommand(r.geoIPPath, r.sha256, r.stateSHA256)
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

// LAPolicyDeviceOwnerAuthenticationWithBiometrics = 1. Query eligibility
// without prompting. The lid, sensor and lockout can change between clicks.
const checkBiometry = `ObjC.import("LocalAuthentication")
$.LAContext.alloc.init.canEvaluatePolicyError(1, Ref())`

func (h *Host) canUseTouchID(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := h.run(ctx, checkBiometry, "/usr/bin/osascript", "-l", "JavaScript", "-")
	return err == nil && string(bytes.TrimSpace(out)) == "true"
}

func (h *Host) authorized(ctx context.Context, r request) ([]byte, error) {
	command, err := r.command()
	if err != nil {
		return nil, err
	}
	// Both routes authorize exactly one request, including the status read
	// after resume or service changes. Never replay a mutation through another prompt.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if h.touchID != nil && h.canUseTouchID(ctx) {
		return h.touchID(ctx, preflight+command)
	}
	script := `try
  return do shell script ` + strconv.Quote(preflight+command) + ` with administrator privileges without altering line endings
on error msg number n
  if n is -128 or n is -60006 then return "clatch.cancelled"
  error msg number n
end try
`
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
	r, err := h.query(ctx, "status")
	if err != nil {
		return client.Status{}, err
	}
	if r.Status == nil || r.List != nil || r.Explanation != nil || r.Plan != nil || r.Status.State == "" {
		return client.Status{}, client.ErrReaderQuery
	}
	return *r.Status, nil
}

func (h *Host) Pause(ctx context.Context, duration time.Duration) (client.Status, error) {
	return h.readStatus(ctx, request{action: "pause", duration: duration})
}

func (h *Host) Resume(ctx context.Context) (client.Status, error) {
	return h.readStatus(ctx, request{action: "resume"})
}

func (h *Host) SetWatchService(ctx context.Context, enable bool) (client.Status, error) {
	action, want := "disable-watch", "absent"
	if enable {
		action, want = "enable-watch", "loaded"
	}
	status, err := h.readStatus(ctx, request{action: action})
	if err == nil && status.WatchService != want {
		return client.Status{}, errors.New("Clatch could not verify the watch service change")
	}
	return status, err
}

func (h *Host) List(ctx context.Context) (client.Whitelist, error) {
	r, err := h.query(ctx, "show")
	if err != nil {
		return client.Whitelist{}, err
	}
	if r.List == nil || r.Status != nil || r.Explanation != nil || r.Plan != nil || r.List.Applied || r.List.Networks == nil {
		return client.Whitelist{}, client.ErrReaderQuery
	}
	return *r.List, nil
}

func (h *Host) Add(ctx context.Context, cidr string) (client.Whitelist, error) {
	return h.whitelist(ctx, request{action: "add", cidr: cidr})
}

func (h *Host) Remove(ctx context.Context, cidr string) (client.Whitelist, error) {
	return h.whitelist(ctx, request{action: "remove", cidr: cidr})
}
