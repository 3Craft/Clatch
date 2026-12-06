package firewall

import (
	"net/netip"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestCaptureRenderers(t *testing.T) {
	tproxy, err := RenderTPROXY("192.0.2.0/24, 198.51.100.0/24", 12345)
	if err != nil || !strings.Contains(tproxy, "table inet clatch_tproxy") || !strings.Contains(tproxy, "tproxy ip to 127.0.0.1:12345 accept") {
		t.Fatalf("unexpected TPROXY rules (err=%v):\n%s", err, tproxy)
	}
	if _, err := RenderTPROXY("", 12345); err == nil {
		t.Fatal("expected RenderTPROXY to reject empty direct set")
	}

	routed, err := RenderRoutedTPROXY(`"br-lan"`, "192.168.56.0/24", "198.51.100.0/24", 12345)
	if err != nil || !strings.Contains(routed, "table inet clatch_openwrt_tproxy") || !strings.Contains(routed, `set lan { type ifname; elements = { "br-lan" }; }`) {
		t.Fatalf("unexpected routed TPROXY rules (err=%v):\n%s", err, routed)
	}
	if _, err := RenderRoutedTPROXY(`"br-lan"`, "", "198.51.100.0/24", 12345); err == nil {
		t.Fatal("expected RenderRoutedTPROXY to reject empty lan4 set")
	}

	tun, err := RenderManagedTUN("192.0.2.0/24", "ens18")
	if err != nil || !strings.Contains(tun, "table inet clatch_mihomo_tun") || !strings.Contains(tun, `iifname != "ens18" return`) {
		t.Fatalf("unexpected managed TUN rules (err=%v):\n%s", err, tun)
	}
	if _, err := RenderManagedTUN("", "ens18"); err == nil {
		t.Fatal("expected RenderManagedTUN to reject empty direct set")
	}

	cfg := policy.Config{
		Interface:  "ens18",
		Diagnostic: &policy.Diagnostic{Source: "192.0.2.20/32", Destination: "198.51.100.7/32"},
	}
	approved := policy.Approved{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")},
	}
	native, err := RenderNativeCapture(cfg, approved, netip.MustParseAddr("192.0.2.10"), 1053, BypassMark, "10.0.85.2")
	if err != nil {
		t.Fatalf("RenderNativeCapture failed: %v", err)
	}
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
	if _, err := RenderNativeCapture(cfg, policy.Approved{}, netip.MustParseAddr("192.0.2.10"), 1053, BypassMark, "10.0.85.2"); err == nil {
		t.Fatal("expected RenderNativeCapture to reject empty direct4 set")
	}
	if RenderNativeDNSRedirect(0) != "" {
		t.Fatal("expected empty DNS redirect when port is 0")
	}
}
