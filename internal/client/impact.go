package client

import (
	"maps"
	"strings"

	"clatch-gateway/internal/policy"
)

// Previews use only the displayed snapshot. nil means the available data
// cannot establish the impact and the confirmation must say so.
func (s State) unfollowImpact(host string) *policy.RevocationImpact {
	ips, ok := s.FollowedNodes[host]
	if !ok || s.Networks == nil {
		return nil
	}
	nodes := maps.Clone(s.FollowedNodes)
	delete(nodes, host)
	after := policy.DirectSources{Static: s.Networks, Nodes: nodes}
	if len(s.GeoIPCodes) > 0 {
		for _, ip := range ips {
			covered, known := s.geoIPNodeMatches[ip]
			if !known {
				// Older Sentinel versions do not project GeoIP overlaps.
				return nil
			}
			if covered {
				after.GeoIP = append(after.GeoIP, ip+"/32")
			}
		}
	}
	impact, _ := policy.PreviewRevocation(ips, after)
	return impact
}

func draftImpact(removed []string, remaining string, geoIP []string) *policy.RevocationImpact {
	after := policy.DirectSources{GeoIP: geoIP, WindowsLoopback: true}
	for line := range strings.SplitSeq(remaining, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		prefix, err := CanonicalIPv4(line)
		if err != nil {
			return nil
		}
		after.Static = append(after.Static, prefix)
	}
	impact, _ := policy.PreviewRevocation(removed, after)
	return impact
}
