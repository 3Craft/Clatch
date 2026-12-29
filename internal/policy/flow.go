package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Flow adds outbound context to an address lookup. Zero means an address-only
// query. Never infer TCP/443 or a source port from missing packet fields.
type Flow struct {
	Protocol   string `json:"protocol,omitempty"`
	Port       uint16 `json:"port,omitempty"`
	SourcePort uint16 `json:"source_port,omitempty"`
	Interface  string `json:"interface,omitempty"`
}

func (f Flow) Valid() bool {
	if f.Interface != "" && (!ValidInterface(f.Interface) || strings.HasPrefix(f.Interface, "-")) {
		return false
	}
	if f.Protocol == "" {
		return f.Port == 0 && f.SourcePort == 0
	}
	return (f.Protocol == "tcp" || f.Protocol == "udp") && f.Port > 0
}

// ParseFlow accepts canonical decimal ports only, including at IPC boundaries.
func ParseFlow(proto, port, source, device string) (Flow, error) {
	f := Flow{Protocol: strings.ToLower(proto), Interface: device}
	parse := func(raw string) (uint16, error) {
		if raw == "" {
			return 0, nil
		}
		n, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != raw {
			return 0, errors.New("expected a port from 1 to 65535")
		}
		return uint16(n), nil
	}
	var err error
	if f.Port, err = parse(port); err != nil {
		return Flow{}, err
	}
	if f.SourcePort, err = parse(source); err != nil {
		return Flow{}, err
	}
	if !f.Valid() {
		return Flow{}, errors.New("provide tcp or udp with a destination port and a valid optional interface")
	}
	return f, nil
}

// TunnelInterface recognizes the interface grammar used by the PF guard.
func (f Flow) TunnelInterface() bool { return darwinTUN.MatchString(f.Interface) }

// ForFlow follows the order in RenderMacOSPF. v comes from the configured
// or live prefix table. The remaining conditions are policy simulations.
// nil tunnels means no runtime evidence for an automatically detected utun.
func (c LoadedConfig) ForFlow(v Verdict, f Flow, tunnels []string) Verdict {
	ip, err := netip.ParseAddr(v.Address)
	if err != nil || !f.Valid() {
		return Verdict{Address: v.Address, Decision: "invalid", Explanation: "Invalid connection."}
	}
	result := func(decision, reason string) Verdict {
		return Verdict{Address: v.Address, Decision: decision, AllowedDirect: strings.HasPrefix(decision, "allow_"), Explanation: reason}
	}
	if c.Mode == ModeSingleArm {
		if f.Interface != "" && f.Interface != c.Single.Interface {
			return result("out_of_scope", "The selected interface is outside this gateway's guarded egress.")
		}
		if f.Protocol != "" && v.Decision == "allow_diagnostic" {
			return result("deny_egress", "Restricted diagnostic probes do not authorize ordinary TCP or UDP traffic.")
		}
		return v
	}
	if c.Mode == ModeRouted {
		if _, ok := c.Routed.FindUplinkByDevice(f.Interface); f.Interface != "" && !ok {
			return result("out_of_scope", "The selected interface is not a configured WAN uplink.")
		}
		if v.Address == "255.255.255.255" {
			if f.Protocol == "udp" && f.Port == 67 && f.SourcePort == 68 {
				return result("allow_dhcp", "A local DHCP client may broadcast from UDP 68 to UDP 67 on the protected WAN.")
			}
			if f.Protocol == "" || f.Protocol == "udp" && f.Port == 67 && f.SourcePort == 0 {
				return result("conditional", "Only local DHCP broadcasts from UDP 68 to UDP 67 are permitted.")
			}
			return result("deny_egress", "Only local DHCP broadcasts may use this destination.")
		}
		return v
	}
	if c.Mode != ModeMacOS || c.MacOS == nil {
		return v
	}
	cfg := c.MacOS
	switch {
	case f.Interface == "" && ip.IsLoopback():
		return result("conditional", "Loopback is unrestricted on lo0. Specify the interface to evaluate this connection.")
	case f.Interface == "lo0":
		return result("allow_loopback", "Loopback traffic on lo0 is unrestricted.")
	case f.TunnelInterface():
		if tunnels == nil && cfg.TUN.Device == "" {
			return result("conditional", "Automatic tunnel selection requires a live check of this interface.")
		}
		if slices.Contains(tunnels, f.Interface) || tunnels == nil && f.Interface == cfg.TUN.Device {
			return result("allow_tun", "Traffic on the selected trusted tunnel does not use the direct whitelist.")
		}
	}
	awdl := cfg.AllowAWDL && (f.Interface == "awdl0" || f.Interface == "llw0")
	if ip.Is4() && f.Protocol == "udp" && f.Port == 67 && cfg.AllowDHCPEnabled() && (f.SourcePort == 68 || f.SourcePort == 0) &&
		slices.ContainsFunc(cfg.DHCPServerPrefixes(), func(p netip.Prefix) bool { return p.Contains(ip) }) {
		if f.SourcePort == 68 {
			return result("allow_dhcp", "The DHCP exception permits UDP 68 to UDP 67 on this network.")
		}
		if !awdl && !v.AllowedDirect {
			return result("conditional", "Specify the UDP source port to check the DHCP exception.")
		}
	}
	if awdl {
		return result("allow_awdl", "Apple Wireless Direct Link is enabled on this interface.")
	}
	if !ip.Is4() {
		return v
	}
	if v.Decision == "allow_lan" {
		if cfg.BlockLANDNSEnabled() {
			if f.Protocol == "" {
				v.LANDNSRestricted = true
			}
			if f.Port == 53 || f.Port == 853 {
				v.Decision = "deny_lan_dns"
				v.AllowedDirect = false
				v.Explanation = "LAN DNS protection precedes LAN access, DNS upstreams and direct exceptions."
			}
		}
		return v
	}
	for _, up := range cfg.DNSUpstreams {
		if up.Address != ip {
			continue
		}
		if f.Protocol == "" && !v.AllowedDirect {
			return result("conditional", "This address has port-specific DNS exceptions. Specify the protocol and port.")
		}
		if f.Protocol == up.Protocol && f.Port == up.Port {
			return result("allow_dns_upstream", fmt.Sprintf("The configured DNS upstream permits %s/%d only for this rule.", up.Protocol, up.Port))
		}
	}
	return v
}
