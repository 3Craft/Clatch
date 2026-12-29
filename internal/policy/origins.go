package policy

import (
	"net/netip"
	"slices"
)

// GrantOrigins contains only categories, never the configured domains or
// policy paths. Multiple grants can coexist behind a single effective prefix.
type GrantOrigins struct {
	Static   bool `json:"static,omitempty"`
	GeoIP    bool `json:"geoip,omitempty"`
	Node     bool `json:"node,omitempty"`
	Loopback bool `json:"loopback,omitempty"`
}

func (s DirectSources) Origins(ip netip.Addr) GrantOrigins {
	contains := func(entries []string) bool {
		return slices.ContainsFunc(entries, func(raw string) bool {
			p, err := netip.ParsePrefix(raw)
			return err == nil && p.Contains(ip)
		})
	}
	out := GrantOrigins{Static: contains(s.Static), GeoIP: contains(s.GeoIP), Loopback: s.WindowsLoopback && ip.IsLoopback()}
	for _, ips := range s.Nodes {
		if slices.Contains(ips, ip.String()) {
			out.Node = true
			break
		}
	}
	return out
}

// Read only on an explicit direct lookup. If a concurrent refresh changed the
// prefix or bindings, omit provenance rather than guessing from the live table.
func (c LoadedConfig) ConfiguredOrigins(v Verdict) GrantOrigins {
	if v.Decision != "allow_direct" || c.Mode == ModeSingleArm && (c.Single.Proxy == nil || c.Single.Proxy.PolicySource == "") {
		return GrantOrigins{}
	}
	ip, err := netip.ParseAddr(v.Address)
	if err != nil || !ip.Is4() {
		return GrantOrigins{}
	}
	path := c.PolicyPath()
	src, err := ReadSource(path)
	if err != nil {
		return GrantOrigins{}
	}
	var nodes NodeBindings
	effective := src.Prefixes
	if c.Mode == ModeMacOS {
		nodes, err = readNodes(src)
		if err != nil || !nodes.Equal(c.MacOS.FollowedNodes) {
			return GrantOrigins{}
		}
		effective, err = nodes.effective(src.Prefixes)
		if err != nil {
			return GrantOrigins{}
		}
	}
	if p, ok := CoveringPrefix(effective, netip.PrefixFrom(ip, 32)); !ok || p.String() != v.MatchedPrefix {
		return GrantOrigins{}
	}
	sources, err := sourceGrants(path, src, nodes)
	if err != nil {
		return GrantOrigins{}
	}
	return sources.Origins(ip)
}
