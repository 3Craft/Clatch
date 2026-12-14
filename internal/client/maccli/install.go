package maccli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

var _ client.Installer = (*Host)(nil)

type installPreview struct {
	Summary, Digest string
	proxyIP         string
}

// Only include the scope of the change in the preview. Do not send paths,
// shell commands or arbitrary warnings across the privileged socket.
func planReply(data []byte) (reply, error) {
	var plan struct {
		Digest         string   `json:"plan_sha256"`
		Mode           string   `json:"mode"`
		GuardMode      string   `json:"guard_mode"`
		Anchor         string   `json:"anchor"`
		DirectNetworks int      `json:"direct_networks"`
		TUNDevices     []string `json:"tun_devices"`
		SyntaxValid    bool     `json:"syntax_valid"`
	}
	if json.Unmarshal(data, &plan) != nil || plan.Mode != "macos" || plan.GuardMode != "pf-single-layer" ||
		!plan.SyntaxValid || plan.DirectNetworks < 1 || !policy.ValidMacOSAnchor(plan.Anchor) || plan.TUNDevices == nil || !geoip.ValidSHA256(plan.Digest) {
		return reply{}, client.ErrReaderQuery
	}
	for _, dev := range plan.TUNDevices {
		if !policy.ValidInterface(dev) || !strings.HasPrefix(dev, "utun") {
			return reply{}, client.ErrReaderQuery
		}
	}
	tun := strings.Join(plan.TUNDevices, ", ")
	if tun == "" {
		tun = "×"
	}
	summary := fmt.Sprintf("PF · %s · IPv4 CIDR × %d · TUN %s · 600 s", plan.Anchor, plan.DirectNetworks, tun)
	return reply{Plan: &installPreview{Summary: summary, Digest: plan.Digest}}, nil
}

func validProxy(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !policy.FakeIPPool.Contains(ip) && ip.String() == raw
}

func (h *Host) Setup(ctx context.Context, step client.Action, argument string) (client.InstallResult, error) {
	h.setupMu.Lock()
	defer h.setupMu.Unlock()
	preview := h.preview
	h.preview = nil
	var result client.InstallResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	var proxyIP string
	switch step {
	case client.PlanInstall, client.StartTrial:
		proxyIP = argument
		if proxyIP != "" && !validProxy(proxyIP) {
			return result, client.ErrInput
		}
		if step == client.StartTrial && (preview == nil || preview.proxyIP != proxyIP) {
			return result, client.ErrInput
		}
	case client.KeepTrial, client.RollbackTrial:
		if argument == "" {
			return result, client.ErrInput
		}
	default:
		return result, client.ErrInput
	}
	before, err := h.Status(ctx)
	if err != nil {
		return result, err
	}
	if before.CanResume {
		return result, client.ErrReaderQuery
	}
	var req request
	switch step {
	case client.PlanInstall, client.StartTrial:
		// Treat an address as a request to create a new configuration.
		// Never substitute a configuration that appeared since the preview.
		switch before.State {
		case "unconfigured":
			if proxyIP == "" {
				return result, client.ErrInput
			}
			if step == client.PlanInstall {
				result.Summary = fmt.Sprintf("PF · %s/32 · LAN + DHCP · IPv6 × · 600 s", proxyIP)
				h.preview = &installPreview{proxyIP: proxyIP, Summary: result.Summary}
				return result, nil
			}
		case "inactive":
			if proxyIP != "" {
				return result, client.ErrInput
			}
			if step == client.PlanInstall {
				r, err := h.query(ctx, "plan")
				if err != nil {
					return result, err
				}
				if r.Plan == nil || r.Plan.Summary == "" || !geoip.ValidSHA256(r.Plan.Digest) || r.Status != nil || r.Explanation != nil || r.List != nil {
					return result, client.ErrReaderQuery
				}
				h.preview = r.Plan
				result.Summary = r.Plan.Summary
				return result, nil
			}
		default:
			return result, client.ErrReaderQuery
		}
		req = request{action: "start-trial", proxyIP: proxyIP, planSHA256: preview.Digest}
	case client.KeepTrial, client.RollbackTrial:
		deadline, err := time.Parse(time.RFC3339, before.ExpiresAt)
		if before.State != "pending" || before.ExpiresAt != argument || err != nil || (step == client.KeepTrial && (before.Verify == nil || !deadline.After(time.Now()))) {
			return result, client.ErrReaderQuery
		}
		req = request{action: "rollback-trial", deadline: before.ExpiresAt}
		if step == client.KeepTrial {
			req.action = "keep-trial"
		}
	}
	data, err := h.authorized(ctx, req)
	if err != nil {
		return result, err
	}
	status, err := decodeStatus(data)
	if err != nil {
		return result, err
	}
	result.Status = &status
	switch {
	case step == client.StartTrial && status.State == "pending":
	case step == client.KeepTrial && status.State == "healthy":
	case step == client.RollbackTrial && status.State == "inactive":
	default:
		return result, client.ErrReaderQuery
	}
	return result, nil
}

// The preflight has already authenticated the executable. Require the new
// CLI guards before creating files, so an older CLI cannot start a partial
// installation. Never consume an apply report containing the PF token.
const trialSupport = `help=$("$cli" help --json)
for flag in --require-inactive --pending-until --expect-plan; do
  if ! printf '%s' "$help" | /usr/bin/grep -Fq -- "\"$flag\""; then
    echo "Update Clatch CLI for guarded trials" >&2
    exit 1
  fi
done
`

const checkNewConfig = `dir=/etc/clatch
if [ -L "$dir" ]; then exit 1; fi
if [ -e "$dir" ]; then
  [ -d "$dir" ] && [ "$(/usr/bin/stat -f %u "$dir")" = 0 ] || exit 1
  mode=$(/usr/bin/stat -f %Lp "$dir")
  [ "$((0$mode & 022))" -eq 0 ] || exit 1
  acl=$(/bin/ls -lde "$dir")
  [ "$(printf '%s\n' "$acl" | /usr/bin/wc -l)" -eq 1 ] || exit 1
fi
for path in "$dir/config.json" "$dir/policy.json"; do
  if [ -e "$path" ] || [ -L "$path" ]; then
    echo "Clatch configuration already exists" >&2
    exit 1
  fi
done
`

func (r request) trialCommand() (string, error) {
	const status = `exec "$cli" status --json`
	switch r.action {
	case "start-trial":
		script := trialSupport
		if r.proxyIP != "" {
			if !validProxy(r.proxyIP) {
				return "", client.ErrInput
			}
			script += checkNewConfig + fmt.Sprintf(`"$cli" init policy --networks %s/32 --output /etc/clatch/policy.json >/dev/null
"$cli" init macos --policy /etc/clatch/policy.json --output /etc/clatch/config.json >/dev/null
`, r.proxyIP)
		} else if !geoip.ValidSHA256(r.planSHA256) {
			return "", client.ErrInput
		}
		script += `plan=$("$cli" install plan --json)
digest=$(printf '%s' "$plan" | /usr/bin/plutil -extract plan_sha256 raw -expect string -o - -)
`
		if r.proxyIP == "" {
			script += fmt.Sprintf("[ \"$digest\" = %s ] || exit 1\n", r.planSHA256)
		}
		return script + `"$cli" install apply --trial 600 --require-inactive --expect-plan "$digest" --json >/dev/null
` + status, nil
	case "keep-trial", "rollback-trial":
		deadline, err := time.Parse(time.RFC3339, r.deadline)
		if err != nil || deadline.UTC().Format(time.RFC3339) != r.deadline {
			return "", client.ErrInput
		}
		action := "confirm"
		if r.action == "rollback-trial" {
			action = "rollback"
		}
		return fmt.Sprintf(`"$cli" install %s --pending-until %s --json >/dev/null
`, action, r.deadline) + status, nil
	default:
		return "", client.ErrInput
	}
}
