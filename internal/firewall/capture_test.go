package firewall

import (
	"strings"
	"testing"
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
}
