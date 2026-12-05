package firewall

import (
	"net/netip"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestCaptureRenderers(t *testing.T) {
	tproxy := RenderTPROXY("192.0.2.0/24, 198.51.100.0/24", 12345)
	if !strings.Contains(tproxy, "table inet clatch_tproxy") || !strings.Contains(tproxy, "tproxy ip to 127.0.0.1:12345 accept") {
		t.Fatalf("unexpected TPROXY rules:\n%s", tproxy)
	}

	routed := RenderRoutedTPROXY(`"br-lan"`, "192.168.56.0/24", "198.51.100.0/24", 12345)
	if !strings.Contains(routed, "table inet clatch_openwrt_tproxy") || !strings.Contains(routed, `set lan { type ifname; elements = { "br-lan" }; }`) {
		t.Fatalf("unexpected routed TPROXY rules:\n%s", routed)
	}

	tun := RenderManagedTUN("192.0.2.0/24", "ens18")
	if !strings.Contains(tun, "table inet clatch_mihomo_tun") || !strings.Contains(tun, `iifname != "ens18" return`) {
		t.Fatalf("unexpected managed TUN rules:\n%s", tun)
	}

	cfg := policy.Config{
		Interface:  "ens18",
		Diagnostic: &policy.Diagnostic{Source: "192.0.2.20/32", Destination: "198.51.100.7/32"},
	}
	approved := policy.Approved{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")},
	}
	native := RenderNativeCapture(cfg, approved, netip.MustParseAddr("192.0.2.10"), 1053, "0x80", "10.0.85.2")
	for _, needle := range []string{
		"table inet clatch_v2raya_tun",
		"table inet clatch_v2raya_lan_dns",
		"redirect to :1053",
		"clatch-native-tun-lan-icmp-diagnostic",
		"snat ip to 192.0.2.10",
	} {
		if !strings.Contains(native, needle) {
			t.Fatalf("native capture rules missing %q:\n%s", needle, native)
		}
	}
	if RenderNativeDNSRedirect(0) != "" {
		t.Fatal("expected empty DNS redirect when port is 0")
	}
}
