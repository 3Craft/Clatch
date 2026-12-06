package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// Verdict describes how Clatch treats direct egress traffic to an IP address.
type Verdict struct {
	Address       string   `json:"address"`
	Decision      string   `json:"decision"`
	AllowedDirect bool     `json:"allowed_direct"`
	MatchedPrefix string   `json:"matched_prefix,omitempty"`
	Flags         []string `json:"flags,omitempty"`
	FlagMask      uint32   `json:"flag_mask"`
	Explanation   string   `json:"explanation"`
}

// FlagNames decodes a policy flag bitmask into human-readable names.
func FlagNames(mask uint32) []string {
	var names []string
	if mask&FlagDirect != 0 {
		names = append(names, "direct")
	}
	if mask&FlagLAN != 0 {
		names = append(names, "lan")
	}
	if mask&FlagLocal != 0 {
		names = append(names, "local")
	}
	if mask&FlagDiagnosticClient != 0 {
		names = append(names, "diagnostic_client")
	}
	if mask&FlagDiagnosticDestination != 0 {
		names = append(names, "diagnostic_destination")
	}
	return names
}

// Explain evaluates longest-prefix match for addr against entries using the
// default Linux dual-layer enforcement wording.
func Explain(addr netip.Addr, entries RuleSet) Verdict {
	return ExplainFor(addr, entries, ExplainOptions{Enforcement: EnforcementLinuxDualLayer})
}

// ExplainFor evaluates longest-prefix match for addr against entries using
// topology-aware enforcement descriptions.
func ExplainFor(addr netip.Addr, entries RuleSet, opts ExplainOptions) Verdict {
	addr = addr.Unmap()
	verdict := Verdict{Address: addr.String()}
	if !addr.IsValid() {
		verdict.Decision = "invalid"
		verdict.Explanation = "Invalid IP address."
		return verdict
	}
	if addr.Is6() {
		if opts.Enforcement == EnforcementMacOSPF {
			verdict.Decision = "deny_ipv6"
			verdict.Explanation = "Public IPv6 egress is disabled by Clatch PF policy; direct IPv6 traffic is dropped."
			return verdict
		}
		// Match bpf/guard.bpf.c: when public_ipv6 is disabled, only ULA (fc00::/7)
		// and link-local (fe80::/10) destinations can match approved IPv6 LPM entries.
		if !addr.IsPrivate() && !addr.IsLinkLocalUnicast() {
			verdict.Decision = "deny_ipv6"
			verdict.Explanation = "Public IPv6 egress is disabled by Clatch policy; direct IPv6 traffic is dropped."
			return verdict
		}
		best, bestMask, matched := matchLongestPrefix(addr, entries, func(p netip.Prefix, _ uint32) bool {
			return p.Addr().Is6()
		})
		if !matched {
			verdict.Decision = "deny_ipv6"
			verdict.Explanation = fmt.Sprintf("%s is local IPv6 (ULA/link-local) but does not match any approved IPv6 prefix; direct IPv6 traffic is dropped.", addr)
			return verdict
		}
		return buildMatchedVerdict(addr, best, bestMask, opts)
	}

	var (
		best     netip.Prefix
		bestMask uint32
		matched  bool
	)
	if opts.Enforcement == EnforcementMacOSPF {
		// PF evaluates <clatch_lan4> quick rules (including block_lan_dns) before
		// <clatch_direct4>, regardless of prefix length inside the direct table.
		best, bestMask, matched = matchLongestPrefix(addr, entries, func(p netip.Prefix, flags uint32) bool {
			return p.Addr().Is4() && flags&FlagLAN != 0
		})
		if !matched {
			best, bestMask, matched = matchLongestPrefix(addr, entries, func(p netip.Prefix, _ uint32) bool {
				return p.Addr().Is4()
			})
		}
	} else {
		best, bestMask, matched = matchLongestPrefix(addr, entries, func(p netip.Prefix, _ uint32) bool {
			return p.Addr().Is4()
		})
	}
	if !matched {
		verdict.Decision = "deny_egress"
		layer := "nftables and TCX"
		if opts.Enforcement == EnforcementMacOSPF {
			layer = "PF"
		}
		verdict.Explanation = fmt.Sprintf(
			"%s does not match any approved direct CIDR; direct egress is blocked by %s (traffic must traverse the proxy).",
			addr, layer,
		)
		return verdict
	}
	return buildMatchedVerdict(addr, best, bestMask, opts)
}

func matchLongestPrefix(addr netip.Addr, entries RuleSet, accept func(netip.Prefix, uint32) bool) (netip.Prefix, uint32, bool) {
	var best netip.Prefix
	var bestMask uint32
	matched := false
	for prefix, flags := range entries {
		if !prefix.IsValid() || !accept(prefix, flags) || !prefix.Contains(addr) {
			continue
		}
		if !matched || prefix.Bits() > best.Bits() {
			best = prefix
			bestMask = flags
			matched = true
		}
	}
	return best, bestMask, matched
}

func buildMatchedVerdict(addr netip.Addr, best netip.Prefix, bestMask uint32, opts ExplainOptions) Verdict {
	verdict := Verdict{
		Address:       addr.String(),
		MatchedPrefix: best.String(),
		FlagMask:      bestMask,
		Flags:         FlagNames(bestMask),
		AllowedDirect: bestMask&FlagDirect != 0,
	}

	switch {
	case bestMask&FlagLocal != 0:
		verdict.Decision = "allow_local"
		verdict.Explanation = fmt.Sprintf("%s matches gateway local host prefix %s; allowed for local/LAN traffic.", addr, best)
	case bestMask&FlagLAN != 0:
		verdict.Decision = "allow_lan"
		if opts.Enforcement == EnforcementMacOSPF && opts.BlockLANDNS {
			verdict.Explanation = fmt.Sprintf("%s matches protected LAN prefix %s; allowed directly on the LAN (TCP/UDP ports 53 and 853 remain blocked by block_lan_dns).", addr, best)
		} else {
			verdict.Explanation = fmt.Sprintf("%s matches protected LAN prefix %s; allowed directly on the LAN.", addr, best)
		}
	case bestMask&FlagDirect != 0:
		verdict.Decision = "allow_direct"
		verdict.Explanation = fmt.Sprintf("%s matches approved direct prefix %s; allowed to egress directly without proxy encapsulation.", addr, best)
	case bestMask&FlagDiagnosticDestination != 0:
		verdict.Decision = "allow_diagnostic"
		verdict.Explanation = fmt.Sprintf("%s matches diagnostic destination %s; blocked for normal egress and allowed only for restricted diagnostic probes.", addr, best)
	default:
		verdict.Decision = "deny_egress"
		verdict.Explanation = fmt.Sprintf("%s matches %s (%s) without the direct flag; direct egress is blocked.", addr, best, strings.Join(verdict.Flags, ", "))
	}
	return verdict
}
