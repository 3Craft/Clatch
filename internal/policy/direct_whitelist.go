package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/system"
)

// DirectWhitelistRequest describes an inspection or edit against a direct policy.json.
type DirectWhitelistRequest struct {
	ConfigPath string
	Action     string
	Inputs     []string
	Replace    bool
	Apply      bool
	macOS      bool // Only the Mac policy interprets followed node metadata.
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
	FollowedNodes  NodeBindings      `json:"followed_nodes,omitempty"`
	Action         string            `json:"action"`
	Config         string            `json:"config"`
	Policy         string            `json:"policy"`
	Applied        bool              `json:"applied"`
	Unchanged      bool              `json:"unchanged"`
	TotalNetworks  int               `json:"total_networks"`
	HostEntries    []string          `json:"host_entries"`
	Networks       []string          `json:"networks,omitempty"`
	Sources        *WhitelistSources `json:"sources,omitempty"`
	Added          []string          `json:"added,omitempty"`
	Removed        []string          `json:"removed,omitempty"`
	AlreadyCovered []string          `json:"already_covered,omitempty"`
	Impact         *RevocationImpact `json:"impact,omitempty"`
	Reload         *ReloadResult     `json:"reload,omitempty"`
}

// WhitelistSources splits an existing policy for display. Networks remains
// the complete, canonical policy for clients that don't use source grouping.
type WhitelistSources struct {
	GeoIPCodes       []string `json:"geoip_codes"`
	GeoIPPreset      string   `json:"geoip_preset,omitempty"`
	GeoIPSHA256      string   `json:"geoip_sha256,omitempty"`
	GeoIPStateSHA256 string   `json:"geoip_state_sha256,omitempty"`
	CustomNetworks   []string `json:"custom_networks"`
}

// Use the same exact-prefix ownership as refresh. A broader custom CIDR must
// not disappear simply because part of it overlaps an imported range.
func whitelistSources(path string, metadata map[string]any, networks []netip.Prefix) *WhitelistSources {
	var snapshot GeoIPRefreshState
	data, err := os.ReadFile(GeoIPStatePath(path))
	if err != nil || DecodeStrictJSON(data, &snapshot, true) != nil || snapshot.Schema != 1 {
		return nil
	}
	if len(snapshot.Networks) == 0 || len(snapshot.Codes) == 0 {
		return nil
	}
	for _, code := range snapshot.Codes {
		if strings.TrimSpace(code) == "" || strings.ContainsAny(code, "\r\n\t") {
			return nil
		}
	}
	// A refresh can replace the policy and its snapshot between reads.
	if meta, ok := metadata["geoip"].(map[string]any); ok {
		if hash, ok := meta["sha256"].(string); ok && hash != snapshot.SHA256 {
			return nil
		}
		if stamp, ok := meta["updated_at"].(string); ok && stamp != snapshot.UpdatedAt {
			return nil
		}
	}
	managed, err := Parse(snapshot.Networks)
	if err != nil {
		return nil
	}
	custom := subtractExactPrefixes(networks, managed)
	if len(custom) == len(networks) {
		return nil
	}
	out := &WhitelistSources{GeoIPCodes: normalizeGeoIPCodes(snapshot.Codes), CustomNetworks: Strings(custom)}
	out.GeoIPPreset = geoip.PresetForSource(snapshot.Source)
	out.GeoIPStateSHA256 = geoIPStateDigest(data)
	// A matching digest can skip authorization only if the entire snapshot
	// is still present. Refresh must otherwise restore any missing prefixes.
	if len(networks)-len(custom) == len(managed) && geoip.ValidSHA256(snapshot.SHA256) {
		out.GeoIPSHA256 = snapshot.SHA256
	}
	return out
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
		if strings.IndexByte(value, '/') >= 0 {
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

// ManageDirectWhitelist previews or atomically applies changes to a routed gateway's policy.json.
func ManageDirectWhitelist(req DirectWhitelistRequest, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = DefaultConfigPath
	}
	cfg, err := ReadRoutedConfig(req.ConfigPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	return ManagePolicyFileWhitelist(req, cfg.Policy, reloadFn)
}

// ManageMacOSDirectWhitelist previews or atomically applies changes to a macOS host guard's policy.json.
func ManageMacOSDirectWhitelist(req DirectWhitelistRequest, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = DefaultConfigPath
	}
	cfg, err := ReadMacOSConfig(req.ConfigPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	req.macOS = true
	return ManagePolicyFileWhitelist(req, cfg.Policy, reloadFn)
}

// ManagePolicyFileWhitelist previews or atomically applies changes to any schema-1 policy.json.
func ManagePolicyFileWhitelist(req DirectWhitelistRequest, policyPath string, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	if !req.Apply {
		return runPolicyFileWhitelist(req, policyPath, nil)
	}
	var res DirectWhitelistResult
	err := system.WithLock(policyPath+".lock", func() error {
		var opErr error
		res, opErr = runPolicyFileWhitelist(req, policyPath, reloadFn)
		return opErr
	})
	return res, err
}

// AddTrialServersLocked saves only the reviewed addresses. The installer holds
// both the policy and PF locks and owns the subsequent guarded trial.
func AddTrialServersLocked(policyPath string, servers []string) error {
	_, err := runPolicyFileWhitelist(DirectWhitelistRequest{Action: "add", Inputs: servers, Apply: true}, policyPath, nil)
	return err
}

func runPolicyFileWhitelist(req DirectWhitelistRequest, policyPath string, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	oldBytes, err := os.ReadFile(policyPath)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	source, err := decodeSourceBytes(oldBytes)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	current := source.Prefixes
	// Read dynamic and static permissions from the same snapshot, even if a
	// background sync ran between reading the configuration and its policy.
	var nodes NodeBindings
	if req.macOS && (req.Action == "show" || !req.Apply && req.Action == "remove") {
		nodes, err = readNodes(source)
		if err != nil {
			return DirectWhitelistResult{}, err
		}
	}

	res := DirectWhitelistResult{
		Action:        req.Action,
		Config:        req.ConfigPath,
		Policy:        policyPath,
		TotalNetworks: len(current),
	}

	if req.Action == "show" {
		res.FollowedNodes = nodes
		res.HostEntries = hostEntries(current)
		res.Networks = source.Networks
		res.Sources = whitelistSources(policyPath, source.Metadata, current)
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

	var nextPrefixes []netip.Prefix
	var alreadyCovered []string

	switch req.Action {
	case "add", "import":
		if req.Action == "import" && req.Replace {
			nextPrefixes = slices.Clone(inputs)
		} else {
			nextPrefixes = make([]netip.Prefix, len(current), len(current)+len(inputs))
			copy(nextPrefixes, current)
			for _, p := range inputs {
				if cover, ok := CoveringPrefix(current, p); ok {
					if cover == p {
						alreadyCovered = append(alreadyCovered, p.String())
					} else {
						alreadyCovered = append(alreadyCovered, fmt.Sprintf("%s (covered by %s)", p, cover))
					}
					continue
				}
				nextPrefixes = append(nextPrefixes, p)
			}
		}
	case "remove":
		for _, p := range inputs {
			if _, found := slices.BinarySearchFunc(current, p, comparePrefix); !found {
				if cover, ok := CoveringPrefix(current, p); ok {
					return DirectWhitelistResult{}, fmt.Errorf("no exact policy entry %s (covered by %s)", p, cover)
				}
				return DirectWhitelistResult{}, fmt.Errorf("no exact policy entry %s", p)
			}
		}
		// Two-pointer filter on two sorted slices.
		nextPrefixes = make([]netip.Prefix, 0, len(current)-len(inputs))
		j := 0
		for _, p := range current {
			for j < len(inputs) && comparePrefix(inputs[j], p) < 0 {
				j++
			}
			if j < len(inputs) && inputs[j] == p {
				j++
				continue
			}
			nextPrefixes = append(nextPrefixes, p)
		}
		if len(nextPrefixes) == 0 {
			return DirectWhitelistResult{}, fmt.Errorf("cannot remove all direct networks from policy")
		}
	default:
		return DirectWhitelistResult{}, fmt.Errorf("unknown whitelist action %q", req.Action)
	}

	next, err := finalizePrefixes(nextPrefixes)
	if err != nil {
		return DirectWhitelistResult{}, err
	}
	if !HasIPv4(next) {
		return DirectWhitelistResult{}, fmt.Errorf("policy requires at least one approved IPv4 destination")
	}

	added, removed := diffPrefixes(current, next)
	nextStrings := Strings(next)
	res.TotalNetworks = len(next)
	res.HostEntries = hostEntries(next)
	res.Networks = nextStrings
	res.Sources = whitelistSources(policyPath, source.Metadata, next)
	res.Added = added
	res.Removed = removed
	res.AlreadyCovered = alreadyCovered

	if len(added) == 0 && len(removed) == 0 {
		res.Unchanged = true
		return res, nil
	}
	if !req.Apply {
		if req.Action == "remove" {
			// The canonical static list cannot contain another entry that
			// overlaps an exact removed prefix. A node can still cover it.
			res.Impact, err = PreviewRevocation(removed, DirectSources{Nodes: nodes})
			if err != nil {
				return DirectWhitelistResult{}, err
			}
		}
		return res, nil
	}

	mode := os.FileMode(0600)
	if info, statErr := os.Stat(policyPath); statErr == nil {
		mode = info.Mode().Perm()
	}

	updatedSource := Source{
		Schema:   1,
		Networks: nextStrings,
		Metadata: source.Metadata,
	}
	if err := system.WriteJSONAtomic(policyPath, updatedSource, mode); err != nil {
		return DirectWhitelistResult{}, fmt.Errorf("write policy %s: %w", policyPath, err)
	}

	if reloadFn != nil {
		reloadRes, err := reloadFn(req.ConfigPath)
		if err != nil {
			if rbErr := system.WriteAtomic(policyPath, oldBytes, mode); rbErr != nil {
				return DirectWhitelistResult{}, errors.Join(
					fmt.Errorf("reload failed: %w", err),
					fmt.Errorf("policy rollback failed: %w", rbErr),
				)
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

// diffPrefixes computes added and removed prefixes between two sorted slices in O(N+M) time.
func diffPrefixes(before, after []netip.Prefix) (added, removed []string) {
	i, j := 0, 0
	for i < len(before) && j < len(after) {
		switch cmp := comparePrefix(before[i], after[j]); {
		case cmp == 0:
			i++
			j++
		case cmp < 0:
			removed = append(removed, prefixString(before[i]))
			i++
		default:
			added = append(added, prefixString(after[j]))
			j++
		}
	}
	for ; i < len(before); i++ {
		removed = append(removed, prefixString(before[i]))
	}
	for ; j < len(after); j++ {
		added = append(added, prefixString(after[j]))
	}
	return added, removed
}
