package policy

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// DirectSources are the individual owners left after an edit. Do not use a
// collapsed effective table here: unrelated grants can share an address.
type DirectSources struct {
	Static, GeoIP   []string
	Nodes           NodeBindings
	WindowsLoopback bool
}

// RevocationImpact counts distinct IPv4 addresses in the removed entries.
// This is a list snapshot, not a prediction of live kernel or routing state.
type RevocationImpact struct {
	Revoked  uint64            `json:"revoked_ipv4"`
	Retained uint64            `json:"retained_ipv4"`
	Entries  []RevocationEntry `json:"entries"`
}

type RevocationEntry struct {
	Prefix    string           `json:"prefix"`
	Revoked   uint64           `json:"revoked_ipv4"`
	Retained  uint64           `json:"retained_ipv4"`
	CoveredBy []RetainedSource `json:"covered_by,omitempty"`
}

type RetainedSource struct {
	Source string `json:"source"` // static, geoip, node or loopback
	Prefix string `json:"prefix"`
	Domain string `json:"domain,omitempty"`
}

// PreviewRevocation intersects the removed IPv4 space with the remaining
// grants. Keep adjacent targets separate, especially consecutive node IPs.
func PreviewRevocation(removed []string, after DirectSources) (*RevocationImpact, error) {
	parsed, err := ParseIPv4Entries(removed)
	if err != nil {
		return nil, err
	}
	targets := parsed[:0]
	for _, p := range parsed {
		if len(targets) == 0 || !targets[len(targets)-1].Contains(p.Addr()) {
			targets = append(targets, p)
		}
	}
	out := &RevocationImpact{Entries: make([]RevocationEntry, len(targets))}
	for i, p := range targets {
		n := uint64(1) << (32 - p.Bits())
		out.Entries[i] = RevocationEntry{Prefix: p.String(), Revoked: n}
		out.Revoked += n
	}
	if len(targets) == 0 {
		return out, nil
	}

	type grant struct {
		prefix         netip.Prefix
		source, domain string
	}
	grants := make([]grant, 0, len(after.Static)+len(after.GeoIP)+len(after.Nodes))
	for kind, entries := range map[string][]string{"static": after.Static, "geoip": after.GeoIP} {
		for _, raw := range entries {
			p, err := netip.ParsePrefix(raw)
			if err != nil || p.Bits() == 0 || p != p.Masked() {
				return nil, errors.New("invalid direct prefix in revocation preview")
			}
			if p.Addr().Is4() {
				grants = append(grants, grant{p, kind, ""})
			}
		}
	}
	if after.WindowsLoopback {
		grants = append(grants, grant{netip.MustParsePrefix("127.0.0.0/8"), "loopback", ""})
	}
	for domain, ips := range after.Nodes {
		if !ValidNodeDomain(domain) {
			return nil, errors.New("invalid node in revocation preview")
		}
		for _, raw := range ips {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !ip.Is4() {
				return nil, errors.New("invalid node address in revocation preview")
			}
			grants = append(grants, grant{netip.PrefixFrom(ip, 32), "node", domain})
		}
	}
	slices.SortFunc(grants, func(a, b grant) int {
		if c := comparePrefix(a.prefix, b.prefix); c != 0 {
			return c
		}
		if c := strings.Compare(a.source, b.source); c != 0 {
			return c
		}
		return strings.Compare(a.domain, b.domain)
	})

	// Both lists are sorted, broader ranges first at equal addresses. Any
	// overlapping CIDRs are nested. Count only the first covering range but
	// retain every owner for the explanation, without iterating over hosts.
	last := make([]netip.Prefix, len(targets))
	first := 0
	for _, g := range slices.Compact(grants) {
		p := g.prefix
		for first < len(targets) && targets[first].Addr().Less(p.Addr()) && !targets[first].Contains(p.Addr()) {
			first++
		}
		for j := first; j < len(targets) && targets[j].Overlaps(p); j++ {
			row := &out.Entries[j]
			row.CoveredBy = append(row.CoveredBy, RetainedSource{g.source, p.String(), g.domain})
			if last[j].Contains(p.Addr()) {
				continue
			}
			last[j] = p
			n := uint64(1) << (32 - max(p.Bits(), targets[j].Bits()))
			row.Retained += n
			row.Revoked -= n
			out.Retained += n
			out.Revoked -= n
		}
	}
	return out, nil
}

func sourceGrants(path string, src Source, nodes NodeBindings) (DirectSources, error) {
	out := DirectSources{Static: src.Networks, Nodes: nodes}
	if s := whitelistSources(path, src.Metadata, src.Prefixes); s != nil {
		out.Static = s.CustomNetworks
		managed, ok := s.ManagedNetworks(src.Networks)
		if !ok {
			return DirectSources{}, errors.New("cannot identify managed prefixes")
		}
		out.GeoIP = managed
	}
	return out, nil
}

// ManagedNetworks returns only the managed part of the canonical policy,
// verifying that all custom prefixes form an ordered subset.
func (s WhitelistSources) ManagedNetworks(networks []string) ([]string, bool) {
	if len(s.CustomNetworks) > len(networks) {
		return nil, false
	}
	managed := make([]string, 0, len(networks)-len(s.CustomNetworks))
	i := 0
	for _, entry := range networks {
		if i < len(s.CustomNetworks) && s.CustomNetworks[i] == entry {
			i++
		} else {
			managed = append(managed, entry)
		}
	}
	return managed, i == len(s.CustomNetworks)
}
