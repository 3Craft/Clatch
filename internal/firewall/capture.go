package firewall

import (
	"fmt"
	"net/netip"
	"strings"

	"clatch-gateway/internal/policy"
)

const (
	TPROXYTableName        = "clatch_tproxy"
	RoutedTPROXYTableName  = "clatch_openwrt_tproxy"
	ManagedTUNTableName    = "clatch_mihomo_tun"
	NativeCaptureTableName = "clatch_v2raya_tun"
	NativeDNSTableName     = "clatch_v2raya_lan_dns"

	// Shared fwmark constants for proxy bypass and transparent interception routing.
	BypassMark           = "0x80"
	CaptureMark          = "0x40"
	CaptureMarkMask      = "0xc0"
	CaptureMarkClearMask = "0xffffff3f"
)

// AllManagedTableNames returns every inet nftables table owned by Clatch across
// standalone, routed-WAN, managed-TUN, and native v2rayA topologies.
func AllManagedTableNames() []string {
	return []string{
		TableName,
		RoutedTableName,
		TPROXYTableName,
		RoutedTPROXYTableName,
		ManagedTUNTableName,
		NativeCaptureTableName,
		NativeDNSTableName,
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

// RenderManagedTUN renders the mihomo managed-TUN interception nftables ruleset.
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

// RenderNativeCapture renders the native v2rayA TUN capture and optional LAN DNS redirect ruleset.
func RenderNativeCapture(config policy.Config, approved policy.Approved, local netip.Addr, port uint16, bypassMark, tunIPv4 string) (string, error) {
	direct4 := policy.Elements(approved.Prefixes, 32)
	if strings.TrimSpace(direct4) == "" {
		return "", fmt.Errorf("native capture rendering requires a non-empty IPv4 direct set")
	}
	if !local.IsValid() || strings.TrimSpace(config.Interface) == "" {
		return "", fmt.Errorf("native capture rendering requires a valid local IPv4 address and interface")
	}
	if bypassMark == "" {
		bypassMark = BypassMark
	}
	direct6 := ""
	if ipv6 := policy.Elements(approved.Prefixes, 128); ipv6 != "" {
		direct6 = "elements = { " + ipv6 + " };"
	}
	diagnostic := ""
	if config.Diagnostic != nil {
		diagnostic = fmt.Sprintf("  iifname %q ip saddr %s ip daddr %s ip protocol icmp icmp type echo-request icmp code 0 "+
			"ip frag-off & 0x3fff == 0 ct state { new, established } counter meta mark set meta mark | "+bypassMark+" "+
			"comment \"clatch-native-tun-lan-icmp-diagnostic\"\n", config.Interface, config.Diagnostic.Source, config.Diagnostic.Destination)
	}
	var output strings.Builder
	fmt.Fprintf(&output, `add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
 set direct4 { type ipv4_addr; flags interval; auto-merge; elements = { %[2]s }; }
 set direct6 { type ipv6_addr; flags interval; auto-merge; %[3]s }
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  iifname %[4]q meta nfproto ipv4 fib daddr type local return
  iifname %[4]q meta l4proto { tcp, udp } th dport 53 counter return comment "clatch-native-tun-dns-lan"
%[5]s  iifname %[4]q ip daddr @direct4 counter meta mark set meta mark | %[8]s comment "clatch-native-tun-direct-lan"
 }
 chain output {
  type route hook output priority mangle; policy accept;
  meta l4proto { tcp, udp } th dport 53 counter return comment "clatch-native-tun-dns-host"
  ip daddr @direct4 counter meta mark set meta mark | %[8]s comment "clatch-native-tun-direct-host"
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  oifname %[4]q meta iif 0 ip saddr %[9]s ip daddr @direct4 counter snat ip to %[6]s comment "clatch-native-tun-local-source"
 }
}
add table inet %[7]s
delete table inet %[7]s
`, NativeCaptureTableName, direct4, direct6, config.Interface, diagnostic, local, NativeDNSTableName, bypassMark, tunIPv4)
	output.WriteString(RenderNativeDNSRedirect(port))
	return output.String(), nil
}

// RenderNativeDNSRedirect renders the LAN DNS redirect table for native v2rayA.
func RenderNativeDNSRedirect(port uint16) string {
	if port == 0 {
		return ""
	}
	return fmt.Sprintf(`table inet %[1]s {
 chain prerouting {
  type nat hook prerouting priority dstnat - 1; policy accept;
  iifname "lo" return
  meta mark & %[3]s == %[3]s return
  meta nfproto ipv4 fib daddr type local meta l4proto { tcp, udp } th dport 53 counter redirect to :%[2]d
 }
}
`, NativeDNSTableName, port, BypassMark)
}
