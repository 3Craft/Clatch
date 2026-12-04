package openwrt

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// WhitelistRequest describes an OpenWrt direct-policy whitelist inspection or edit.
type WhitelistRequest struct {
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

// ReloadResult summarizes a live OpenWrt policy reload across uplinks and nftables.
type ReloadResult struct {
	Config         string               `json:"config"`
	Policy         string               `json:"policy"`
	DirectNetworks int                  `json:"direct_networks"`
	NFTApplied     bool                 `json:"nft_applied"`
	Uplinks        []ReloadUplinkResult `json:"uplinks"`
}

// WhitelistResult reports the outcome of an OpenWrt whitelist inspection or edit.
type WhitelistResult struct {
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

// ManageWhitelist previews or atomically applies changes to the OpenWrt policy.json
// and hot-reloads active TCX eBPF maps and nftables when Apply is true.
func ManageWhitelist(req WhitelistRequest) (WhitelistResult, error) {
	return manageWhitelistWithHook(req, applyLivePolicyReload)
}

type liveReloadHook func(configPath string) (ReloadResult, error)

func manageWhitelistWithHook(req WhitelistRequest, reloadFn liveReloadHook) (WhitelistResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = DefaultConfigPath
	}
	cfg, err := ReadConfig(req.ConfigPath)
	if err != nil {
		return WhitelistResult{}, err
	}
	source, err := policy.ReadSource(cfg.Policy)
	if err != nil {
		return WhitelistResult{}, err
	}
	current, err := policy.Parse(source.Networks)
	if err != nil {
		return WhitelistResult{}, err
	}

	res := WhitelistResult{
		Action:        req.Action,
		Config:        req.ConfigPath,
		Policy:        cfg.Policy,
		TotalNetworks: len(current),
		HostEntries:   hostEntries(current),
		Networks:      policy.Strings(current),
	}

	if req.Action == "show" {
		res.Unchanged = true
		return res, nil
	}

	inputs, err := ParseIPv4Entries(req.Inputs)
	if err != nil {
		return WhitelistResult{}, err
	}
	if len(inputs) == 0 {
		return WhitelistResult{}, fmt.Errorf("no IPv4 addresses or CIDRs supplied")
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
					return WhitelistResult{}, fmt.Errorf("no exact policy entry %s (covered by %s)", p, cover)
				}
				return WhitelistResult{}, fmt.Errorf("no exact policy entry %s", p)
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
			return WhitelistResult{}, fmt.Errorf("cannot remove all direct networks from policy")
		}
	default:
		return WhitelistResult{}, fmt.Errorf("unknown whitelist action %q", req.Action)
	}

	next, err := policy.Parse(nextRaw)
	if err != nil {
		return WhitelistResult{}, err
	}
	if policy.Elements(next, 32) == "" {
		return WhitelistResult{}, fmt.Errorf("policy requires at least one approved IPv4 destination")
	}

	added, removed = diffPrefixes(current, next)
	res.TotalNetworks = len(next)
	res.HostEntries = hostEntries(next)
	res.Networks = policy.Strings(next)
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

	oldBytes, err := os.ReadFile(cfg.Policy)
	if err != nil {
		return WhitelistResult{}, err
	}
	mode := os.FileMode(0600)
	if info, statErr := os.Stat(cfg.Policy); statErr == nil {
		mode = info.Mode().Perm()
	}

	updatedSource := policy.Source{
		Schema:   1,
		Networks: policy.Strings(next),
		Metadata: source.Metadata,
	}
	newBytes, err := json.MarshalIndent(updatedSource, "", "  ")
	if err != nil {
		return WhitelistResult{}, err
	}
	newBytes = append(newBytes, '\n')

	if err := system.WriteAtomic(cfg.Policy, newBytes, mode); err != nil {
		return WhitelistResult{}, fmt.Errorf("write policy %s: %w", cfg.Policy, err)
	}

	if reloadFn != nil {
		reloadRes, err := reloadFn(req.ConfigPath)
		if err != nil {
			// Restore previous policy.json so disk state stays consistent with kernel state.
			if rbErr := system.WriteAtomic(cfg.Policy, oldBytes, mode); rbErr != nil {
				return WhitelistResult{}, fmt.Errorf("reload failed (%v); policy rollback also failed: %w", err, rbErr)
			}
			return WhitelistResult{}, fmt.Errorf("reload failed (policy.json restored): %w", err)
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
