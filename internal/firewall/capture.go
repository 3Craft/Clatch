package firewall

import (
	"fmt"
	"strings"
)

const (
	TPROXYTableName       = "clatch_tproxy"
	RoutedTPROXYTableName = "clatch_openwrt_tproxy"
	ManagedTUNTableName   = "clatch_mihomo_tun"

	// Shared fwmark constants for proxy bypass and transparent interception routing.
	BypassMark           = "0x80"
	CaptureMark          = "0x40"
	CaptureMarkMask      = "0xc0"
	CaptureMarkClearMask = "0xffffff3f"
)

// AllManagedTableNames returns every inet nftables table owned by Clatch across
// standalone TPROXY, routed-WAN, and managed-TUN topologies.
func AllManagedTableNames() []string {
	return []string{
		TableName,
		RoutedTableName,
		TPROXYTableName,
		RoutedTPROXYTableName,
		ManagedTUNTableName,
	}
}

// RenderTPROXY renders the standalone TPROXY interception nftables ruleset.
func RenderTPROXY(direct string, port uint16) (string, error) {
	if strings.TrimSpace(direct) == "" {
		return "", fmt.Errorf("TPROXY rendering requires a non-empty IPv4 direct set")
	}
	if port == 0 {
		return "", fmt.Errorf("TPROXY rendering requires a non-zero port")
	}
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
 set direct4 { type ipv4_addr; flags interval; auto-merge; elements = { %[2]s }; }
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  meta nfproto != ipv4 return
  meta mark & %[4]s != 0 return
  ip daddr 127.0.0.0/8 return
  ip daddr @direct4 return
  meta l4proto { tcp, udp } meta mark set %[5]s tproxy ip to 127.0.0.1:%[3]d accept
 }
 chain output {
  type route hook output priority mangle; policy accept;
  meta nfproto != ipv4 return
  meta mark & %[4]s != 0 return
  ip daddr 127.0.0.0/8 return
  ip daddr @direct4 return
  meta l4proto { tcp, udp } meta mark set %[5]s
 }
}
`, TPROXYTableName, direct, port, BypassMark, CaptureMark), nil
}

// RenderRoutedTPROXY renders the routed-WAN LAN TPROXY interception nftables ruleset.
// Note: direct4 intentionally omits auto-merge for compatibility with older OpenWrt nftables
// kernels; policy.Parse already collapses and deduplicates all prefixes before rendering.
func RenderRoutedTPROXY(lanDevices, lan4, direct4 string, port uint16) (string, error) {
	if strings.TrimSpace(lanDevices) == "" || strings.TrimSpace(lan4) == "" || strings.TrimSpace(direct4) == "" {
		return "", fmt.Errorf("routed TPROXY rendering requires non-empty LAN devices, LAN4, and direct4 sets")
	}
	if port == 0 {
		return "", fmt.Errorf("routed TPROXY rendering requires a non-zero port")
	}
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
 set lan { type ifname; elements = { %[2]s }; }
 set lan4 { type ipv4_addr; flags interval; elements = { %[3]s }; }
 set direct4 { type ipv4_addr; flags interval; elements = { %[4]s }; }
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  meta nfproto != ipv4 return
  iifname != @lan return
  ip saddr != @lan4 return
  fib daddr type local return
  ip daddr @lan4 return
  ip daddr @direct4 return
  meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:%[5]d meta mark set (meta mark & %[6]s) | %[7]s counter accept
 }
}
`, RoutedTPROXYTableName, lanDevices, lan4, direct4, port, CaptureMarkClearMask, CaptureMark), nil
}

// RenderManagedTUN renders the standalone managed-TUN interception nftables ruleset.
func RenderManagedTUN(direct, iface string) (string, error) {
	if strings.TrimSpace(direct) == "" || strings.TrimSpace(iface) == "" {
		return "", fmt.Errorf("managed TUN rendering requires a non-empty IPv4 direct set and interface")
	}
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
 set direct4 { type ipv4_addr; flags interval; auto-merge; elements = { %[2]s }; }
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  iifname != "%[3]s" return
  meta nfproto != ipv4 return
  meta mark & %[4]s != 0 return
  ip daddr @direct4 return
  meta l4proto { tcp, udp } counter meta mark set %[5]s comment "clatch-tun-route-lan"
 }
 chain output {
  type route hook output priority mangle; policy accept;
  meta nfproto != ipv4 return
  meta mark & %[4]s != 0 return
  ip daddr 127.0.0.0/8 return
  ip daddr @direct4 return
  meta l4proto { tcp, udp } counter meta mark set %[5]s comment "clatch-tun-route-host"
 }
}
`, ManagedTUNTableName, direct, iface, BypassMark, CaptureMark), nil
}
