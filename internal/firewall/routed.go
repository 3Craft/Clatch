package firewall

import (
	"fmt"
	"slices"
	"strings"

	"clatch-gateway/internal/policy"
)

// RoutedTableName is the inet nftables table enforcing routed-WAN egress policy.
const RoutedTableName = "clatch_routed_wan"

// RoutedQuarantineTableName is an independent fail-closed inet nftables table used to block
// all egress on present WAN interfaces whose dual-layer guard cannot be verified, without
// affecting healthy verified backup uplinks.
const RoutedQuarantineTableName = "clatch_routed_quarantine"

// QuoteDevices formats interface names as a comma-separated quoted nftables element list.
func QuoteDevices(list []string) string {
	quoted := make([]string, 0, len(list))
	for _, dev := range list {
		quoted = append(quoted, fmt.Sprintf("%q", dev))
	}
	return strings.Join(quoted, ", ")
}

// RenderRoutedQuarantine renders an independent fail-closed drop ruleset for unprotected WAN devices.
func RenderRoutedQuarantine(devices []string) (string, error) {
	clean := make([]string, 0, len(devices))
	seen := make(map[string]bool, len(devices))
	for _, dev := range devices {
		if !policy.ValidInterface(dev) {
			return "", fmt.Errorf("invalid quarantine device %q", dev)
		}
		if seen[dev] {
			continue
		}
		seen[dev] = true
		clean = append(clean, dev)
	}
	if len(clean) == 0 {
		return "", fmt.Errorf("routed quarantine rendering requires at least one device")
	}
	slices.Sort(clean)
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
 set quarantined { type ifname; elements = { %[2]s }; }
 chain forward_quarantine {
  type filter hook forward priority -20; policy accept;
  oifname @quarantined counter drop
 }
 chain egress_quarantine {
  type filter hook postrouting priority 100; policy accept;
  oifname @quarantined counter drop
 }
}
`, RoutedQuarantineTableName, QuoteDevices(clean)), nil
}

// RenderRoutedGuard renders the deterministic inet nftables ruleset for a routed-WAN gateway.
// Note: direct4 intentionally omits auto-merge for compatibility with older OpenWrt nftables
// kernels; policy.Parse already collapses and deduplicates all prefixes before rendering.
func RenderRoutedGuard(c policy.RoutedConfig) (string, error) {
	if len(c.Uplinks) == 0 || len(c.LANDevices) == 0 {
		return "", fmt.Errorf("routed guard rendering requires at least one uplink and one LAN device")
	}
	lan4 := strings.TrimSpace(c.LAN4Elements())
	direct4 := strings.TrimSpace(c.Direct4Elements())
	if lan4 == "" || direct4 == "" {
		return "", fmt.Errorf("routed guard rendering requires non-empty IPv4 LAN and direct prefix sets")
	}
	wan := make([]string, 0, len(c.Uplinks))
	for _, u := range c.Uplinks {
		wan = append(wan, u.Device)
	}
	local := append([]string{"lo"}, c.LANDevices...)
	local = append(local, c.UnmanagedEgressDevices...)
	if c.ProxyDevice != "" {
		local = append(local, c.ProxyDevice)
	}
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
 set wan { type ifname; elements = { %[2]s }; }
 set lan { type ifname; elements = { %[3]s }; }
 set local_devices { type ifname; elements = { %[4]s }; }
 set lan4 { type ipv4_addr; flags interval; elements = { %[5]s }; }
 set direct4 { type ipv4_addr; flags interval; elements = { %[6]s }; }
 chain pre_snat {
  type filter hook forward priority -10; policy accept;
  oifname @wan iifname @lan ip saddr @lan4 ip daddr @direct4 counter accept
  oifname @wan counter drop
 }
 chain physical_egress {
  type filter hook postrouting priority 110; policy drop;
  oifname @local_devices accept
  oifname @wan meta iif 0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 counter accept
  oifname @wan ip daddr 255.255.255.255 counter drop
  oifname @wan ip daddr @direct4 counter accept
  counter drop
 }
}
`, RoutedTableName, QuoteDevices(wan), QuoteDevices(c.LANDevices), QuoteDevices(local), lan4, direct4), nil
}
