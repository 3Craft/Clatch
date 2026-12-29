package linuxcli

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

// A helper invocation serves one request and any reads needed to confirm it.
// Never accept CLI options, file names, URLs, or arbitrary subcommands.
type command func(...string) ([]byte, error)

func (run command) request(args []string) (receipt, error) {
	var r receipt
	switch {
	case slices.Equal(args, []string{"status"}):
		s, err := run.status()
		r.Status = s
		return r, err
	case slices.Equal(args, []string{"show"}):
		list, err := run.list()
		r.List = list
		return r, err
	case slices.Equal(args, []string{"resume"}):
		data, err := run("resume")
		if err != nil {
			return r, err
		}
		var resp struct {
			Mode     string   `json:"mode"`
			Resumed  bool     `json:"resumed"`
			Warnings []string `json:"warnings"`
		}
		if json.Unmarshal(data, &resp) != nil || resp.Mode != string(policy.ModeSingleArm) || !resp.Resumed {
			return r, client.ErrReaderQuery
		}
		s, err := run.status()
		if err != nil {
			return r, err
		}
		s.Warnings = append(s.Warnings, resp.Warnings...)
		r.Status = s
	case len(args) == 2 && args[0] == "pause":
		minutes, err := client.Minutes(args[1])
		if err != nil {
			return r, err
		}
		data, err := run("pause", "--for", strconv.Itoa(minutes)+"m")
		if err != nil {
			return r, err
		}
		var resp struct {
			Mode     string   `json:"mode"`
			Paused   bool     `json:"paused"`
			Expires  string   `json:"expires_at"`
			Warnings []string `json:"warnings"`
		}
		if json.Unmarshal(data, &resp) != nil || resp.Mode != string(policy.ModeSingleArm) || !resp.Paused {
			return r, client.ErrReaderQuery
		}
		if _, err := time.Parse(time.RFC3339, resp.Expires); err != nil {
			return r, client.ErrReaderQuery
		}
		r.Status = &client.Status{State: "paused", CanResume: true, ExpiresAt: resp.Expires, Warnings: resp.Warnings}
	case len(args) == 2 && (args[0] == "add" || args[0] == "remove"):
		list, err := run.edit(args[0], args[1])
		r.List = list
		return r, err
	case len(args) == 3 && args[0] == "geoip":
		geo, err := run.update(args[1], args[2])
		r.GeoIP = geo
		return r, err
	case slices.Equal(args, []string{"health"}):
		data, err := run("health")
		if err != nil {
			return r, err
		}
		probes, err := client.DecodeHealth(data)
		if err != nil {
			return r, err
		}
		r.Health = &probes
	case (len(args) == 2 || len(args) == 6) && args[0] == "explain":
		ip, err := netip.ParseAddr(args[1])
		if err != nil || ip.Zone() != "" || ip.Is4In6() {
			return r, client.ErrInput
		}
		var flow policy.Flow
		params := []string{"explain", ip.String(), "--live"}
		if len(args) == 6 {
			port, src := args[3], args[4]
			if port == "0" {
				port = ""
			}
			if src == "0" {
				src = ""
			}
			flow, err = policy.ParseFlow(args[2], port, src, args[5])
			if err != nil || flow == (policy.Flow{}) {
				return r, client.ErrInput
			}
			if flow.Port != 0 {
				params = append(params, "--proto", flow.Protocol, "--port", port)
			}
			if flow.SourcePort != 0 {
				params = append(params, "--source-port", src)
			}
			if flow.Interface != "" {
				params = append(params, "--interface", flow.Interface)
			}
		}
		data, err := run(params...)
		if err != nil {
			return r, err
		}
		result, err := client.DecodeFlow(data, ip, string(policy.ModeSingleArm), flow)
		if err != nil {
			return r, err
		}
		r.Explanation = &result
	default:
		return r, client.ErrInput
	}
	return r, nil
}

func (run command) status() (*client.Status, error) {
	data, err := run("status")
	if err != nil {
		return nil, err
	}
	var v struct {
		Mode     string   `json:"mode"`
		State    string   `json:"state"`
		Healthy  *bool    `json:"healthy"`
		Issues   []string `json:"issues"`
		Warnings []string `json:"warnings"`
		Details  struct {
			Interface string `json:"interface"`
			Backend   string `json:"backend"`
			Verified  bool   `json:"guard_verified"`
			Count     *int   `json:"direct_networks"`
			Pause     *struct {
				Expires string `json:"expires_at"`
			} `json:"pause"`
			Deployment *struct {
				Kind             string     `json:"kind"`
				Backup           string     `json:"backup"`
				State            string     `json:"state"`
				RollbackDeadline *time.Time `json:"rollback_deadline"`
			} `json:"deployment"`
		} `json:"details"`
	}
	if json.Unmarshal(data, &v) != nil || v.Mode != string(policy.ModeSingleArm) || v.Healthy == nil || *v.Healthy != (v.State == "healthy") {
		return nil, client.ErrReaderQuery
	}
	d := v.Details
	s := &client.Status{State: v.State, Interface: d.Interface, Backend: d.Backend, Issues: v.Issues, Warnings: v.Warnings}
	if d.Pause != nil {
		s.CanResume = true
		s.ExpiresAt = d.Pause.Expires
	}
	switch s.State {
	case "healthy":
		if !d.Verified || !policy.ValidInterface(d.Interface) || d.Count == nil || *d.Count < 1 || s.CanResume || len(v.Issues) > 0 {
			return nil, client.ErrReaderQuery
		}
		s.Verify = &client.Verification{ExpectedNetworks: *d.Count}
	case "paused":
		s.CanResume = true
		return s, nil
	case "degraded", "inactive":
	default:
		return nil, client.ErrReaderQuery
	}
	// A guard may pass verification before its install has been confirmed.
	// Keep rollback available during a degraded trial. Only a verified
	// trial with a live deadline can be confirmed.
	if install := d.Deployment; install != nil {
		if install.Kind != "install" || install.Backup == "" {
			return nil, client.ErrReaderQuery
		}
		switch install.State {
		case "armed", "applied":
			s.State = "pending"
			s.ExternalTrial = install.State != "applied" || install.Backup != backupPath
			if install.RollbackDeadline != nil {
				s.ExpiresAt = install.RollbackDeadline.Format(time.RFC3339)
			}
		case "confirmed":
		default:
			return nil, client.ErrReaderQuery
		}
	}
	// Missing counters don't imply zero drops, nor do they invalidate a
	// successful guard verification. A paused gateway has no active counter.
	var stats struct {
		Mode   string  `json:"mode"`
		Denied *uint64 `json:"deny_total"`
	}
	if data, err := run("stats"); err == nil && json.Unmarshal(data, &stats) == nil && stats.Mode == v.Mode {
		s.Denied = stats.Denied
	}
	return s, nil
}

func (run command) list() (*client.Whitelist, error) {
	data, err := run("whitelist", "show")
	if err != nil {
		return nil, err
	}
	list, err := client.DecodeWhitelist(data, "show")
	if err != nil {
		return nil, err
	}
	return &list, nil
}

func (run command) edit(action, value string) (*client.Whitelist, error) {
	prefix, err := client.CanonicalIPv4(value)
	if err != nil {
		return nil, err
	}
	if action == "remove" {
		// The user may have opened the editor before a GeoIP refresh.
		current, err := run.list()
		if err != nil {
			return nil, err
		}
		if !slices.Contains(current.Networks, prefix) {
			return nil, client.ErrNotFound
		}
	}
	data, err := run("whitelist", action, prefix, "--apply")
	if err != nil {
		return nil, err
	}
	result, err := client.DecodeWhitelist(data, action)
	if err != nil {
		return nil, err
	}
	// Only "show" splits managed networks from editable rows.
	list, err := run.list()
	if err != nil {
		if result.Applied {
			return nil, client.ErrAppliedUnverified
		}
		return nil, err
	}
	list.Applied = result.Applied
	list.AlreadyCovered = result.AlreadyCovered
	if list.Applied {
		list.Verified, err = run.status()
		if err != nil {
			return nil, client.ErrAppliedUnverified
		}
	}
	return list, nil
}

func (run command) update(preset, hash string) (*client.GeoIPResult, error) {
	if !validSelection(preset, hash) {
		return nil, client.ErrGeoIPChanged
	}
	current, err := run.list()
	if err != nil {
		return nil, err
	}
	if !slices.Equal(current.GeoIPCodes, []string{"CN"}) || current.UpdatePreset() != preset || current.GeoIPStateSHA256 != hash {
		return nil, client.ErrGeoIPChanged
	}
	// Only the CLI's built-in, checksummed presets are accepted, with the
	// source snapshot rechecked by the CLI under its policy write lock.
	data, err := run("whitelist", "refresh", "--source", preset, "--geoip-code", "CN", "--expect-geoip-state", hash, "--apply")
	if err != nil {
		return nil, err
	}
	var g policy.GeoIPRefreshResult
	if json.Unmarshal(data, &g) != nil || g.Action != "refresh" || !slices.Equal(g.Codes, []string{"CN"}) ||
		!g.SHA256Verified || !geoip.ValidSHA256(g.GeoIPSHA256) || !g.Guardrails.Passed || g.Applied == g.Unchanged ||
		g.GeoIPAdded < 0 || g.GeoIPRemoved < 0 || (g.Applied && (g.Reload == nil || !g.Reload.NFTApplied)) {
		return nil, client.ErrReaderQuery
	}
	result := &client.GeoIPResult{Applied: g.Applied, Added: g.GeoIPAdded, Removed: g.GeoIPRemoved}
	if g.Applied {
		result.List, err = run.list()
		if err != nil {
			return nil, client.ErrAppliedUnverified
		}
		result.Verified, err = run.status()
		if err != nil {
			return nil, client.ErrAppliedUnverified
		}
	}
	return result, nil
}
