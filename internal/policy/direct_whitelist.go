package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"clatch-gateway/internal/system"
)

// DirectWhitelistRequest describes an inspection or edit against a routed gateway's direct policy.json.
type DirectWhitelistRequest struct {
	ConfigPath string
	Action     string
	Inputs     []string
	Replace    bool
	Apply      bool
}

// ReloadUplinkResult reports live kernel reload state for one configured uplink.
type ReloadUplinkResult struct {
	Network   string `json:"network"`
	Device    string `json:"device"`
	Status    string `json:"status"` // "reloaded" or "not_attached"
	Ifindex   uint32 `json:"ifindex,omitempty"`
	LinkID    uint32 `json:"link_id,omitempty"`
	ProgramID uint32 `json:"program_id,omitempty"`
}

// ReloadResult summarizes a live policy reload across Linux uplinks/nftables or macOS PF.
type ReloadResult struct {
	Config         string               `json:"config"`
	Policy         string               `json:"policy"`
	DirectNetworks int                  `json:"direct_networks"`
	NFTApplied     bool                 `json:"nft_applied,omitempty"`
	PFApplied      bool                 `json:"pf_applied,omitempty"`
	Anchor         string               `json:"anchor,omitempty"`
	TUNDevices     []string             `json:"tun_devices,omitempty"`
	Uplinks        []ReloadUplinkResult `json:"uplinks,omitempty"`
}

// DirectWhitelistResult reports the outcome of a direct whitelist inspection or edit.
type DirectWhitelistResult struct {
	Action         string        `json:"action"`
	Config         string        `json:"config"`
	Policy         string        `json:"policy"`
	Applied        bool          `json:"applied"`
	Unchanged      bool          `json:"unchanged"`
	TotalNetworks  int           `json:"total_networks"`
	HostEntries    []string      `json:"host_entries"`
	Networks       []string      `json:"networks,omitempty"`
	Added          []string      `json:"added,omitempty"`
	Removed        []string      `json:"removed,omitempty"`
	AlreadyCovered []string      `json:"already_covered,omitempty"`
	Reload         *ReloadResult `json:"reload,omitempty"`
}

// LiveReloadFunc atomically applies the updated policy.json to live kernel state.
type LiveReloadFunc func(configPath string) (ReloadResult, error)

// ParseIPv4Entries parses bare IPv4 addresses (defaulting to /32) and canonical IPv4 CIDRs.
func ParseIPv4Entries(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(value, "/") {
			parsed, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("invalid IP or CIDR %q", value)
			}
			prefix = parsed
		} else {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return nil, fmt.Errorf("invalid IP or CIDR %q", value)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.IsValid() || prefix.Masked() != prefix || prefix.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted CIDR %q", value)
		}
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("direct policy is IPv4-only: %q", value)
		}
		out = append(out, prefix)
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out), nil
}

// ManageDirectWhitelist previews or atomically applies changes to a routed gateway's policy.json
// and invokes reloadFn when Apply is true.
func ManageDirectWhitelist(req DirectWhitelistRequest, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = DefaultConfigPath
	}
	cfg, err := ReadRoutedConfig(req.ConfigPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	return managePolicyFileWhitelist(req, cfg.Policy, reloadFn)
}

// ManageMacOSDirectWhitelist previews or atomically applies changes to a macOS host guard's policy.json
// and invokes reloadFn when Apply is true.
func ManageMacOSDirectWhitelist(req DirectWhitelistRequest, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = DefaultConfigPath
	}
	cfg, err := ReadMacOSConfig(req.ConfigPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	return managePolicyFileWhitelist(req, cfg.Policy, reloadFn)
}

func managePolicyFileWhitelist(req DirectWhitelistRequest, policyPath string, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	source, err := ReadSource(policyPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	current, err := Parse(source.Networks)
	if err != nil {
		return DirectWhitelistResult{}, err
	}

	res := DirectWhitelistResult{
		Action:        req.Action,
		Config:        req.ConfigPath,
		Policy:        policyPath,
		TotalNetworks: len(current),
		HostEntries:   hostEntries(current),
		Networks:      Strings(current),
	}

	if req.Action == "show" {
		res.Unchanged = true
		return res, nil
	}

	inputs, err := ParseIPv4Entries(req.Inputs)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	if len(inputs) == 0 {
		return DirectWhitelistResult{}, fmt.Errorf("no IPv4 addresses or CIDRs supplied")
	}

	var nextRaw []string
	var added, removed, alreadyCovered []string

	switch req.Action {
	case "add", "import":
		if req.Action == "import" && req.Replace {
			nextRaw = make([]string, 0, len(inputs))
			for _, p := range inputs {
				nextRaw = append(nextRaw, p.String())
			}
		} else {
			nextRaw = append([]string{}, source.Networks...)
			for _, p := range inputs {
				if cover, ok := coveringPrefix(current, p); ok {
					if cover == p {
						alreadyCovered = append(alreadyCovered, p.String())
					} else {
						alreadyCovered = append(alreadyCovered, fmt.Sprintf("%s (covered by %s)", p, cover))
					}
					continue
				}
				nextRaw = append(nextRaw, p.String())
			}
		}
	case "remove":
		toRemove := make(map[netip.Prefix]bool, len(inputs))
		for _, p := range inputs {
			if !slices.Contains(current, p) {
				if cover, ok := coveringPrefix(current, p); ok {
					return DirectWhitelistResult{}, fmt.Errorf("no exact policy entry %s (covered by %s)", p, cover)
				}
				return DirectWhitelistResult{}, fmt.Errorf("no exact policy entry %s", p)
			}
			toRemove[p] = true
		}
		nextRaw = make([]string, 0, len(current))
		for _, p := range current {
			if !toRemove[p] {
				nextRaw = append(nextRaw, p.String())
			}
		}
		if len(nextRaw) == 0 {
			return DirectWhitelistResult{}, fmt.Errorf("cannot remove all direct networks from policy")
		}
	default:
		return DirectWhitelistResult{}, fmt.Errorf("unknown whitelist action %q", req.Action)
	}

	next, err := Parse(nextRaw)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	if Elements(next, 32) == "" {
		return DirectWhitelistResult{}, fmt.Errorf("policy requires at least one approved IPv4 destination")
	}

	added, removed = diffPrefixes(current, next)
	res.TotalNetworks = len(next)
	res.HostEntries = hostEntries(next)
	res.Networks = Strings(next)
	res.Added = added
	res.Removed = removed
	res.AlreadyCovered = alreadyCovered

	if len(added) == 0 && len(removed) == 0 {
		res.Unchanged = true
		return res, nil
	}
	if !req.Apply {
		return res, nil
	}

	oldBytes, err := os.ReadFile(policyPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	mode := os.FileMode(0600)
	if info, statErr := os.Stat(policyPath); statErr == nil {
		mode = info.Mode().Perm()
	}

	updatedSource := Source{
		Schema:   1,
		Networks: Strings(next),
		Metadata: source.Metadata,
	}
	newBytes, err := json.MarshalIndent(updatedSource, "", "  ")
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	newBytes = append(newBytes, '\n')

	if err := system.WriteAtomic(policyPath, newBytes, mode); err != nil {
		return DirectWhitelistResult{}, fmt.Errorf("write policy %s: %w", policyPath, err)
	}

	if reloadFn != nil {
		reloadRes, err := reloadFn(req.ConfigPath)
		if err != nil {
			// Restore previous policy.json so disk state stays consistent with kernel state.
			if rbErr := system.WriteAtomic(policyPath, oldBytes, mode); rbErr != nil {
				return DirectWhitelistResult{}, fmt.Errorf("reload failed (%v); policy rollback also failed: %w", err, rbErr)
			}
			return DirectWhitelistResult{}, fmt.Errorf("reload failed (policy.json restored): %w", err)
		}
		res.Reload = &reloadRes
	}
	res.Applied = true
	return res, nil
}

func hostEntries(prefixes []netip.Prefix) []string {
	out := make([]string, 0)
	for _, p := range prefixes {
		if p.Addr().Is4() && p.Bits() == 32 {
			out = append(out, p.String())
		}
	}
	return out
}

func coveringPrefix(prefixes []netip.Prefix, target netip.Prefix) (netip.Prefix, bool) {
	for _, p := range prefixes {
		if p.Bits() <= target.Bits() && p.Contains(target.Addr()) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func diffPrefixes(before, after []netip.Prefix) (added, removed []string) {
	bSet := make(map[netip.Prefix]bool, len(before))
	for _, p := range before {
		bSet[p] = true
	}
	aSet := make(map[netip.Prefix]bool, len(after))
	for _, p := range after {
		aSet[p] = true
		if !bSet[p] {
			added = append(added, p.String())
		}
	}
	for _, p := range before {
		if !aSet[p] {
			removed = append(removed, p.String())
		}
	}
	return added, removed
}

func comparePrefix(a, b netip.Prefix) int {
	if order := a.Addr().Compare(b.Addr()); order != 0 {
		return order
	}
	return a.Bits() - b.Bits()
}
