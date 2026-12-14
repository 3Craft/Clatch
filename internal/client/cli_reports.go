package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"clatch-gateway/internal/geoip"
)

// DecodeHealth projects only completed probes. A failed check still produces
// a usable JSON report on stdout, whereas an invocation error has no probes.
func DecodeHealth(data []byte) (Health, error) {
	type probe struct {
		Role  string `json:"role"`
		State string `json:"state"`
	}
	var report struct {
		Passed *bool   `json:"passed"`
		DNS    []probe `json:"dns"`
		HTTP   []probe `json:"http"`
	}
	if json.Unmarshal(data, &report) != nil || report.Passed == nil || len(report.HTTP) != 2 {
		return Health{}, ErrReaderQuery
	}
	// A skipped probe provides no evidence of success. A failed result takes
	// precedence over a skipped result when combining DNS transports.
	summarize := func(probes []probe) (string, bool) {
		if len(probes) == 0 {
			return "", true
		}
		state := "ok"
		for _, p := range probes {
			switch p.State {
			case "passed":
			case "failed":
				state = "failed"
			case "skipped":
				if state != "failed" {
					state = ""
				}
			default:
				return "", false
			}
		}
		return state, true
	}
	var out Health
	var valid bool
	out.DNS, valid = summarize(report.DNS)
	if !valid || report.HTTP[0].Role == report.HTTP[1].Role {
		return Health{}, ErrReaderQuery
	}
	for _, p := range report.HTTP {
		state, ok := summarize([]probe{p})
		if !ok {
			return Health{}, ErrReaderQuery
		}
		switch p.Role {
		case "direct":
			out.Direct = state
		case "proxy":
			out.Proxy = state
		default:
			return Health{}, ErrReaderQuery
		}
	}
	allPassed := (out.DNS == "ok" || len(report.DNS) == 0) && out.Direct == "ok" && out.Proxy == "ok"
	if *report.Passed != allPassed {
		// A failing report with all green probes may indicate a separate
		// connection tracking failure. Never display it as a clean check.
		return Health{}, ErrReaderQuery
	}
	return out, nil
}

// DecodeExplain requires a live lookup of the requested address and topology.
// The displayed decision is always the live one, including during drift.
func DecodeExplain(data []byte, ip netip.Addr, mode string) (Explanation, error) {
	type verdict struct {
		Address  string `json:"address"`
		Decision string `json:"decision"`
		Prefix   string `json:"matched_prefix"`
		Flags    uint32 `json:"flag_mask"`
	}
	var report struct {
		Mode    string  `json:"mode"`
		Live    bool    `json:"live"`
		Matches *bool   `json:"live_matches_config"`
		Config  verdict `json:"verdict"`
		Current verdict `json:"live_verdict"`
	}
	if !ip.IsValid() || ip.Zone() != "" || json.Unmarshal(data, &report) != nil || report.Mode != mode ||
		(mode != "macos" && mode != "single-arm") || !report.Live || report.Matches == nil || *report.Matches != (report.Current == report.Config) {
		return Explanation{}, ErrReaderQuery
	}
	for _, v := range []verdict{report.Config, report.Current} {
		if v.Address != ip.String() {
			return Explanation{}, ErrReaderQuery
		}
		switch v.Decision {
		case "allow_local", "allow_lan", "allow_direct", "allow_diagnostic":
			if v.Prefix == "" {
				return Explanation{}, ErrReaderQuery
			}
		case "deny_ipv6":
			if !ip.Is6() {
				return Explanation{}, ErrReaderQuery
			}
		case "deny_egress":
		default:
			return Explanation{}, ErrReaderQuery
		}
		if v.Prefix != "" {
			p, err := netip.ParsePrefix(v.Prefix)
			if err != nil || p.Bits() == 0 || p.Masked() != p || !p.Contains(ip) {
				return Explanation{}, ErrReaderQuery
			}
		}
	}
	v := report.Current
	return Explanation{Address: v.Address, Decision: v.Decision, Prefix: v.Prefix, Live: true, Mismatch: !*report.Matches}, nil
}

// DecodeWhitelist accepts only policy fields from the CLI. A verified status
// must come from a separate status command, never from the whitelist payload.
func DecodeWhitelist(data []byte, action string) (Whitelist, error) {
	var result struct {
		FollowedNodes  map[string][]string `json:"followed_nodes"`
		Action         string              `json:"action"`
		Networks       []string            `json:"networks"`
		Applied        *bool               `json:"applied"`
		AlreadyCovered []string            `json:"already_covered"`
		Sources        *struct {
			GeoIPCodes       []string `json:"geoip_codes"`
			GeoIPPreset      string   `json:"geoip_preset"`
			GeoIPSHA256      string   `json:"geoip_sha256"`
			GeoIPStateSHA256 string   `json:"geoip_state_sha256"`
			CustomNetworks   []string `json:"custom_networks"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return Whitelist{}, fmt.Errorf("decode clatch whitelist: %w", err)
	}
	if len(result.Networks) == 0 || result.Applied == nil || (result.Action != "" && result.Action != action) {
		return Whitelist{}, errors.New("invalid Clatch whitelist report")
	}
	if (action == "show" && *result.Applied) || (action != "show" && !*result.Applied && len(result.AlreadyCovered) == 0) {
		return Whitelist{}, errors.New("Clatch did not confirm the whitelist operation")
	}
	// Policy files may contain IPv6 entries. Display them, but only allow
	// editing canonical IPv4 prefixes through the privileged command.
	for _, entry := range result.Networks {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil || prefix.Bits() == 0 || prefix.Masked() != prefix {
			return Whitelist{}, fmt.Errorf("invalid whitelist prefix %q", entry)
		}
	}
	out := Whitelist{FollowedNodes: result.FollowedNodes, Networks: result.Networks, Applied: *result.Applied, AlreadyCovered: result.AlreadyCovered}
	if sources := result.Sources; sources != nil {
		if len(sources.GeoIPCodes) == 0 || sources.CustomNetworks == nil || len(sources.CustomNetworks) >= len(result.Networks) {
			return Whitelist{}, errors.New("invalid whitelist sources")
		}
		for _, code := range sources.GeoIPCodes {
			if code == "" || strings.ContainsAny(code, "\r\n\t") {
				return Whitelist{}, errors.New("invalid GeoIP code")
			}
		}
		// A custom list must be an ordered subset of the validated policy.
		i := 0
		for _, entry := range result.Networks {
			if i < len(sources.CustomNetworks) && sources.CustomNetworks[i] == entry {
				i++
			}
		}
		if i != len(sources.CustomNetworks) {
			return Whitelist{}, errors.New("unknown custom network")
		}
		out.Networks, out.GeoIPCodes = sources.CustomNetworks, sources.GeoIPCodes
		switch sources.GeoIPPreset {
		case "v2fly", "loyalsoldier":
			out.GeoIPPreset = sources.GeoIPPreset
		}
		if geoip.ValidSHA256(sources.GeoIPSHA256) {
			out.GeoIPSHA256 = sources.GeoIPSHA256
		}
		if geoip.ValidSHA256(sources.GeoIPStateSHA256) {
			out.GeoIPStateSHA256 = sources.GeoIPStateSHA256
		}
	}
	return out, nil
}
