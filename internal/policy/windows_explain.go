package policy

import (
	"errors"
	"net/netip"
)

// ExplainWindows uses the effective CIDRs from winguard.Plan, including
// loopback and managed entries. The WFP plan is independent of ports. It
// describes protected adapters only, never a live filter or excluded TUN.
func ExplainWindows(ip netip.Addr, direct []string) (Verdict, error) {
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" {
		return Verdict{}, errors.New("invalid Windows plan address")
	}
	v := Verdict{Address: ip.String()}
	if ip.Is6() {
		v.Decision = "deny_ipv6"
		v.Explanation = "The Windows plan blocks IPv6 except ::1 on protected adapters."
		if ip.IsLoopback() {
			v.Decision, v.MatchedPrefix, v.AllowedDirect = "allow_loopback", "::1/128", true
			v.Explanation = "The Windows plan allows IPv6 loopback."
		}
		return v, nil
	}
	var best netip.Prefix
	for _, raw := range direct {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p.Masked() != p {
			return Verdict{}, errors.New("invalid direct IPv4 prefix in Windows plan")
		}
		if p.Contains(ip) && p.Bits() > best.Bits() {
			best = p
		}
	}
	if !best.IsValid() {
		v.Decision = "deny_egress"
		v.Explanation = "The Windows plan blocks this destination on protected adapters for all ports."
		return v, nil
	}
	v.Decision, v.MatchedPrefix, v.AllowedDirect = "allow_direct", best.String(), true
	v.FlagMask, v.Flags = FlagDirect, FlagNames(FlagDirect)
	v.Explanation = "This destination matches a direct exception for all ports in the Windows plan."
	return v, nil
}
