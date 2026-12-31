package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

var _ client.Installer = (*Host)(nil)

type installPreview struct {
	Summary, Digest string
	input           client.InstallInput
	ips             []string
	flClash         bool
	cnData          []byte
	cnDigest        string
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
		DirectCIDRs    []string `json:"direct_cidrs"`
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
	if plan.DirectCIDRs != nil {
		if len(plan.DirectCIDRs) != plan.DirectNetworks || len(plan.DirectCIDRs) > 16 {
			return reply{}, client.ErrReaderQuery
		}
		for _, cidr := range plan.DirectCIDRs {
			if prefix, err := netip.ParsePrefix(cidr); err != nil || !prefix.Addr().Is4() || prefix.Masked().String() != cidr {
				return reply{}, client.ErrReaderQuery
			}
		}
		summary += "\n" + strings.Join(plan.DirectCIDRs, ", ")
	}
	return reply{Plan: &installPreview{Summary: summary, Digest: plan.Digest}}, nil
}

const flClashSelector = "28.0.0.0/32"

func (h *Host) activeFlClash() (bool, error) {
	if h.flClashTUN == nil {
		return false, nil
	}
	return h.flClashTUN()
}

func hasFlClashFakeIP(ips []string) bool {
	pool := netip.MustParsePrefix("28.0.0.0/8")
	for _, ip := range ips {
		if pool.Contains(client.ProxyIPv4(ip)) {
			return true
		}
	}
	return false
}

// Resolve only explicitly selected servers and freeze both the answers and
// verified dataset in memory. StartTrial never resolves or downloads again.
func (h *Host) newPreview(ctx context.Context, input client.InstallInput) (*installPreview, error) {
	servers := client.SetupServers(input.Servers)
	if len(servers) == 0 {
		return nil, client.ErrInput
	}
	domains := policy.NodeBindings{}
	for _, host := range servers {
		if policy.ValidNodeDomain(host) {
			domains[host] = nil
		}
	}
	fl, err := h.activeFlClash()
	if err != nil {
		return nil, err
	}
	answers := policy.ResolveNodes(ctx, domains, h.lookup)
	plan := &installPreview{input: input, flClash: fl}
	for _, host := range servers {
		if _, ok := domains[host]; !ok {
			plan.ips = append(plan.ips, host)
		} else if len(answers[host]) == 0 {
			return nil, fmt.Errorf("%w: %s", client.ErrSetupDNS, host)
		} else {
			plan.ips = append(plan.ips, answers[host]...)
		}
	}
	slices.Sort(plan.ips)
	plan.ips = slices.Compact(plan.ips)
	plan.Summary = "PF · LAN + DHCP · IPv6 × · 600 s"
	if fl {
		if hasFlClashFakeIP(plan.ips) {
			return nil, client.ErrFlClashFakeIP
		}
		plan.Summary += " · FlClash TUN " + flClashSelector
	}
	if input.GeoIPCN {
		if err := h.previewCN(ctx, plan, ""); err != nil {
			return nil, err
		}
	}
	plan.Summary += "\n" + strings.Join(plan.ips, "/32, ") + "/32"
	return plan, nil
}

func (h *Host) previewCN(ctx context.Context, plan *installPreview, mark string) error {
	data, _, digest, err := geoip.Download(ctx, geoip.Source{Preset: "v2fly", HTTPClient: h.httpClient})
	if err != nil {
		return fmt.Errorf("%w: %w", client.ErrSetupGeoIP, err)
	}
	networks, err := policy.CheckedGeoIPCN(data, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", client.ErrSetupGeoIP, err)
	}
	plan.cnData, plan.cnDigest = data, digest
	plan.Summary += fmt.Sprintf("\n%sGeoIP CN · V2Fly · IPv4 CIDR × %d", mark, len(networks))
	return nil
}

func (h *Host) savedPreview(ctx context.Context, input client.InstallInput) (*installPreview, error) {
	r, err := h.query(ctx, "plan")
	if err != nil {
		return nil, err
	}
	if r.Plan == nil || r.Plan.Summary == "" || !geoip.ValidSHA256(r.Plan.Digest) || r.Status != nil || r.Explanation != nil || r.List != nil {
		return nil, client.ErrReaderQuery
	}
	plan := &installPreview{input: input, Summary: r.Plan.Summary, Digest: r.Plan.Digest}
	if !input.AddToSaved && !input.ResetPolicy {
		return plan, nil
	}
	mark := "+ "
	if input.ResetPolicy {
		mark = "→ "
	}
	if input.Servers != "" {
		selection, err := h.newPreview(ctx, client.InstallInput{Servers: input.Servers})
		if err != nil {
			return nil, err
		}
		plan.flClash, plan.ips = selection.flClash, selection.ips
		plan.Summary += "\n" + mark + strings.Join(plan.ips, "/32, ") + "/32"
	}
	if input.GeoIPCN {
		if !input.ResetPolicy {
			list, err := h.List(ctx)
			if err != nil {
				return nil, err
			}
			if len(list.GeoIPCodes) > 0 || list.GeoIPStateSHA256 != "" {
				return nil, client.ErrGeoIPChanged
			}
		}
		if err := h.previewCN(ctx, plan, mark); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// DiscardPreview releases the downloaded dataset when the user cancels.
func (h *Host) DiscardPreview() {
	h.setupMu.Lock()
	defer h.setupMu.Unlock()
	h.preview = nil
}

func (h *Host) Setup(ctx context.Context, step client.Action, input client.InstallInput) (client.InstallResult, error) {
	h.setupMu.Lock()
	defer h.setupMu.Unlock()
	preview := h.preview
	h.preview = nil
	var result client.InstallResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	switch step {
	case client.PlanInstall, client.StartTrial:
		if input.Deadline != "" || input.ResetPolicy && (input.AddToSaved || input.Servers == "") ||
			input.Servers == "" && input.AddToSaved != input.GeoIPCN {
			return result, client.ErrInput
		}
		if step == client.StartTrial && (preview == nil || preview.input != input) {
			return result, client.ErrInput
		}
	case client.KeepTrial, client.RollbackTrial:
		if input.Deadline == "" || input.Servers != "" || input.GeoIPCN || input.AddToSaved || input.ResetPolicy {
			return result, client.ErrInput
		}
	default:
		return result, client.ErrInput
	}
	before, err := h.Status(ctx)
	if err != nil {
		return result, err
	}
	if before.CanResume || before.ExternalTrial {
		return result, client.ErrReaderQuery
	}
	var req request
	switch step {
	case client.PlanInstall, client.StartTrial:
		// A saved plan and a new configuration are never interchangeable,
		// even if the user specified the same addresses.
		saved := input.ResetPolicy || input.AddToSaved || input.Servers == ""
		if input.ResetPolicy && (before.WatchService != "absent" || before.Verify == nil) {
			return client.InstallResult{Status: &before}, client.ErrSetupChanged
		}
		if saved && before.State != "inactive" || !saved && before.State != "unconfigured" {
			return client.InstallResult{Status: &before}, client.ErrSetupChanged
		}
		if step == client.PlanInstall {
			if saved && before.Verify != nil && len(before.Verify.TUNDevices) == 0 {
				return result, client.ErrSetupTUN
			}
			if saved {
				h.preview, err = h.savedPreview(ctx, input)
			} else {
				h.preview, err = h.newPreview(ctx, input)
			}
			if err != nil {
				return result, err
			}
			result.Summary = h.preview.Summary
			return result, nil
		}
		if input.Servers != "" {
			fl, err := h.activeFlClash()
			if err != nil || fl != preview.flClash {
				return client.InstallResult{Status: &before}, client.ErrSetupTUN
			}
		}
		if saved != (preview.Digest != "") || input.Servers != "" && len(preview.ips) == 0 {
			return result, client.ErrInput
		}
		req = request{action: "start-trial", resetPolicy: input.ResetPolicy, proxyIPs: preview.ips, flClash: preview.flClash, planSHA256: preview.Digest}
		if input.AddToSaved || input.GeoIPCN || input.ResetPolicy {
			// Check as the desktop account before asking for authorization.
			// Repeat the same capability check inside the authorized command.
			check := preflight + trialSupport(saved, input.GeoIPCN, input.ResetPolicy)
			if _, err := h.run(ctx, check, "/usr/bin/env", "-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "/bin/sh", "-s"); err != nil {
				if strings.Contains(err.Error(), "Update Clatch CLI for guarded trials") {
					err = client.ErrSetupCLI
				}
				return client.InstallResult{Status: &before}, err
			}
		}
		if input.GeoIPCN {
			req.geoIPPath, err = stageGeoIP("v2fly", preview.cnData)
			if err != nil {
				return result, err
			}
			defer os.Remove(req.geoIPPath)
			req.sha256 = preview.cnDigest
		}
	case client.KeepTrial, client.RollbackTrial:
		deadline, err := time.Parse(time.RFC3339, before.ExpiresAt)
		if before.State != "pending" || before.ExpiresAt != input.Deadline || err != nil || (step == client.KeepTrial && (before.Verify == nil || !deadline.After(time.Now()))) {
			return result, client.ErrReaderQuery
		}
		req = request{action: "rollback-trial", deadline: before.ExpiresAt}
		if step == client.KeepTrial {
			req.action = "keep-trial"
		}
	}
	data, err := h.authorized(ctx, req)
	var status client.Status
	if err == nil {
		status, err = decodeStatus(data)
	}
	if err != nil {
		if errors.Is(err, client.ErrCancelled) || errors.Is(err, client.ErrTouchID) {
			return result, err
		}
		// The operation may have succeeded even if its receipt was lost.
		// Recover the timer and rollback controls without repeating a write.
		if current, readErr := h.Status(ctx); readErr == nil {
			result.Status = &current
		}
		switch {
		case strings.Contains(err.Error(), "Update Clatch CLI for guarded trials"):
			return result, client.ErrSetupCLI
		case strings.Contains(err.Error(), "trial policy changed"), strings.Contains(err.Error(), "trial backup changed"):
			return result, client.ErrTrialRestore
		case strings.Contains(err.Error(), "GeoIP state already exists"):
			return result, client.ErrGeoIPChanged
		case strings.Contains(err.Error(), "PF installation plan changed"):
			return result, client.ErrSetupChanged
		case strings.Contains(err.Error(), "no matching proxy tunnel"):
			return result, client.ErrSetupTUN
		}
		return result, fmt.Errorf("%w: %w", client.ErrTrialStatus, err)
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
func trialSupport(add, cn, reset bool) string {
	flags := "--require-inactive --pending-until --expect-plan"
	if add {
		flags += " --add-server-ips"
	}
	if reset {
		flags += " --reset-policy"
	}
	if cn {
		if add {
			flags += " --add-geoip-cn"
		}
		flags += " --geoip-sha256"
	}
	return `help=$("$cli" help --json)
for flag in ` + flags + `; do
  if ! printf '%s' "$help" | /usr/bin/grep -Fq -- "\"$flag\""; then
    echo "Update Clatch CLI for guarded trials" >&2
    exit 1
  fi
done
`
}

const checkNewConfig = `dir=/etc/clatch
if [ -L "$dir" ]; then exit 1; fi
if [ -e "$dir" ]; then
  [ -d "$dir" ] && [ "$(/usr/bin/stat -f %u "$dir")" = 0 ] || exit 1
  mode=$(/usr/bin/stat -f %Lp "$dir")
  [ "$((0$mode & 022))" -eq 0 ] || exit 1
  acl=$(/bin/ls -lde "$dir")
  [ "$(printf '%s\n' "$acl" | /usr/bin/wc -l)" -eq 1 ] || exit 1
fi
for path in "$dir/config.json" "$dir/policy.json" "$dir/policy.json.geoip-state.json"; do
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
		hasGeo := r.geoIPPath != "" || r.sha256 != ""
		if hasGeo && (geoip.StagedPreset(r.geoIPPath) != "v2fly" || !geoip.ValidSHA256(r.sha256)) {
			return "", client.ErrInput
		}
		if r.resetPolicy && (r.planSHA256 == "" || len(r.proxyIPs) == 0) {
			return "", client.ErrInput
		}
		script := trialSupport(r.planSHA256 != "" && (len(r.proxyIPs) > 0 || hasGeo), hasGeo, r.resetPolicy)
		for _, ip := range r.proxyIPs {
			if !client.ProxyIPv4(ip).IsValid() {
				return "", client.ErrInput
			}
		}
		if r.flClash && hasFlClashFakeIP(r.proxyIPs) {
			return "", client.ErrFlClashFakeIP
		}
		add := ""
		if r.planSHA256 != "" {
			if !geoip.ValidSHA256(r.planSHA256) {
				return "", client.ErrInput
			}
			if len(r.proxyIPs) != 0 {
				add = " --add-server-ips " + strings.Join(r.proxyIPs, ",")
			}
			if hasGeo {
				add += fmt.Sprintf(" --add-geoip-cn %s --geoip-sha256 %s", r.geoIPPath, r.sha256)
			}
			if r.resetPolicy {
				add += " --reset-policy"
			}
		} else {
			if len(r.proxyIPs) == 0 {
				return "", client.ErrInput
			}
			networks := strings.Join(r.proxyIPs, "/32,") + "/32"
			tunFlags := ""
			if r.flClash {
				tunFlags = " --tun-cidr " + flClashSelector
			}
			geoFlags := ""
			if hasGeo {
				geoFlags = fmt.Sprintf(" --geoip %s --geoip-code CN --geoip-sha256 %s", r.geoIPPath, r.sha256)
			}
			script += checkNewConfig + fmt.Sprintf(`"$cli" init policy --networks %s%s --output /etc/clatch/policy.json >/dev/null
"$cli" init macos%s --policy /etc/clatch/policy.json --output /etc/clatch/config.json >/dev/null
`, networks, geoFlags, tunFlags)
		}
		script += `plan=$("$cli" install plan --json)
digest=$(printf '%s' "$plan" | /usr/bin/plutil -extract plan_sha256 raw -expect string -o - -)
`
		if r.planSHA256 != "" {
			script += fmt.Sprintf("[ \"$digest\" = %s ] || { echo \"PF installation plan changed\" >&2; exit 1; }\n", r.planSHA256)
		}
		return script + `"$cli" install apply --trial 600 --require-inactive --expect-plan "$digest"` + add + ` --json >/dev/null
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
