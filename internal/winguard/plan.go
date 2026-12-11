// Package winguard plans host egress restrictions for a local application proxy.
package winguard

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
)

type Config struct {
	DirectCIDRs []string `json:"direct_cidrs"`
}

type Report struct {
	Action      string   `json:"action"`
	Active      bool     `json:"active"`
	DirectCIDRs []string `json:"direct_cidrs,omitempty"`
	IPv4Blocks  int      `json:"ipv4_blocks"`
}

type interval struct{ first, last uint32 }

func Plan(cfg Config) (Report, error) {
	report, _, err := plan(cfg)
	return report, err
}

func plan(cfg Config) (Report, []interval, error) {
	const maxEntries = 4096
	if len(cfg.DirectCIDRs) > maxEntries {
		return Report{}, nil, fmt.Errorf("at most %d direct IPv4 prefixes are supported", maxEntries)
	}
	// Loopback is always reachable so clients can talk to a local HTTP/SOCKS proxy.
	prefixes := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	for _, raw := range cfg.DirectCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 {
			return Report{}, nil, fmt.Errorf("invalid direct IPv4 CIDR %q (expected a canonical /1 through /32)", raw)
		}
		prefixes = append(prefixes, p)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if cmp := prefixes[i].Addr().Compare(prefixes[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	prefixes = slices.Compact(prefixes)
	report := Report{Action: "plan"}
	var blocked []interval
	var cursor uint64
	for _, p := range prefixes {
		ip := p.Addr().As4()
		start := uint64(binary.BigEndian.Uint32(ip[:]))
		end := start + (uint64(1) << (32 - p.Bits()))
		if end <= cursor {
			continue
		}
		report.DirectCIDRs = append(report.DirectCIDRs, p.String())
		if start > cursor {
			blocked = append(blocked, interval{uint32(cursor), uint32(start - 1)})
		}
		cursor = end
	}
	if cursor <= math.MaxUint32 {
		blocked = append(blocked, interval{uint32(cursor), math.MaxUint32})
	}
	if len(blocked) == 0 {
		return Report{}, nil, fmt.Errorf("direct CIDRs cover all IPv4 addresses")
	}
	report.IPv4Blocks = len(blocked)
	return report, blocked, nil
}
