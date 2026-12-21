package firewall

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestRenderMacOSPFAndTable(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.10/32","203.0.113.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := policy.MacOSConfig{
		Schema:      1,
		Platform:    "macos",
		Policy:      polPath,
		Anchor:      "work.ontology.clatch.guard",
		AllowLAN:    policy.BoolPtr(true),
		BlockLANDNS: policy.BoolPtr(true),
		AllowDHCP:   policy.BoolPtr(true),
		AllowAWDL:   false,
		LogDenied:   policy.BoolPtr(true),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}

	inlineRules, err := RenderMacOSPF(cfg, []string{"utun1024"}, "")
	if err != nil {
		t.Fatalf("RenderMacOSPF inline: %v", err)
	}
	for _, want := range []string{
		`table <clatch_direct4> persist { 198.51.100.10/32, 203.0.113.0/24 }`,
		`table <clatch_lan4> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }`,
		`table <clatch_dhcp4> const { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 255.255.255.255/32 }`,
		`pass quick on lo0 all label "allow_loopback"`,
		`pass quick on utun1024 all keep state (if-bound) label "allow_tun"`,
		`pass out quick inet proto udp from any port 68 to <clatch_dhcp4> port 67 keep state label "allow_dhcp"`,
		`pass in quick inet proto udp from <clatch_dhcp4> port 67 to any port 68 keep state label "allow_dhcp"`,
		`block drop out log quick inet proto { tcp udp } to <clatch_lan4> port { 53 853 } label "deny_lan_dns"`,
		`pass out quick inet to <clatch_direct4> keep state label "allow_direct"`,
		`block drop out log quick inet6 all label "deny_ipv6"`,
		`block drop out log quick inet all label "deny_destination"`,
	} {
		if !strings.Contains(inlineRules, want) {
			t.Errorf("inline PF rules missing %q:\n%s", want, inlineRules)
		}
	}
	for _, forbidden := range []string{
		`to any port 67`,
		`from any port 67`,
	} {
		if strings.Contains(inlineRules, forbidden) {
			t.Errorf("inline PF rules must not contain unscoped DHCP rule %q:\n%s", forbidden, inlineRules)
		}
	}
	if strings.Contains(inlineRules, "awdl0") {
		t.Errorf("expected awdl0 to be excluded when allow_awdl=false:\n%s", inlineRules)
	}
	if strings.Contains(inlineRules, `label "allow_dns_upstream"`) {
		t.Errorf("unexpected DNS upstream rule with no upstreams:\n%s", inlineRules)
	}

	cfgNoDHCP := cfg
	cfgNoDHCP.AllowDHCP = policy.BoolPtr(false)
	noDHCPRules, err := RenderMacOSPF(cfgNoDHCP, []string{"utun1024"}, "")
	if err != nil {
		t.Fatalf("RenderMacOSPF allow_dhcp=false: %v", err)
	}
	if strings.Contains(noDHCPRules, PFDHCPTable) || strings.Contains(noDHCPRules, `label "allow_dhcp"`) {
		t.Errorf("expected no DHCP table or rules when allow_dhcp=false:\n%s", noDHCPRules)
	}

	cfg.DNSUpstreams = []policy.MacOSDNSUpstream{
		{Address: netip.MustParseAddr("192.0.2.53"), Protocol: "tcp", Port: 853},
		{Address: netip.MustParseAddr("192.168.0.53"), Protocol: "udp", Port: 53},
	}

	fileRules, err := RenderMacOSPF(cfg, nil, "/etc/clatch/pf-direct4.table")
	if err != nil {
		t.Fatalf("RenderMacOSPF table file: %v", err)
	}
	if !strings.Contains(fileRules, `table <clatch_direct4> persist file "/etc/clatch/pf-direct4.table"`) {
		t.Errorf("expected table file directive:\n%s", fileRules)
	}
	if strings.Contains(fileRules, `label "allow_tun"`) {
		t.Errorf("expected no allow_tun rule when no TUN is active:\n%s", fileRules)
	}
	for _, want := range []string{
		`pass out quick inet proto tcp to 192.0.2.53 port 853 keep state label "allow_dns_upstream"`,
		`pass out quick inet proto udp to 192.168.0.53 port 53 keep state label "allow_dns_upstream"`,
	} {
		upstreamRule := strings.Index(fileRules, want)
		if upstreamRule < 0 {
			t.Errorf("PF rules missing %q:\n%s", want, fileRules)
		} else if upstreamRule < strings.Index(fileRules, `label "deny_lan_dns"`) ||
			upstreamRule > strings.Index(fileRules, `label "deny_destination"`) {
			t.Errorf("DNS rule must follow LAN DNS denial and precede default denial:\n%s", fileRules)
		}
	}

	table := RenderPFTable([]netip.Prefix{
		netip.MustParsePrefix("198.51.100.10/32"),
		netip.MustParsePrefix("203.0.113.0/24"),
	})
	if table != "198.51.100.10/32\n203.0.113.0/24\n" {
		t.Errorf("unexpected table content: %q", table)
	}

	mainPF := RenderMacOSMainPF("work.ontology.clatch.guard", "/etc/clatch/pf-guard.conf")
	for _, want := range []string{
		`anchor "com.apple/*"`,
		`load anchor "com.apple" from "/etc/pf.anchors/com.apple"`,
		`anchor "work.ontology.clatch.guard"`,
		`load anchor "work.ontology.clatch.guard" from "/etc/clatch/pf-guard.conf"`,
	} {
		if !strings.Contains(mainPF, want) {
			t.Errorf("main PF wrapper missing %q:\n%s", want, mainPF)
		}
	}

	plist := RenderMacOSLaunchDaemon("work.ontology.clatch.watch", "/usr/local/bin/clatch", "/etc/clatch/config.json", 5*1e9, true, "223.5.5.5")
	for _, want := range []string{
		`<string>work.ontology.clatch.watch</string>`,
		`<string>watch</string>`,
		"<string>--interval</string>\n    <string>5</string>",
		`<string>--sync-mihomo</string>`,
		`<string>223.5.5.5</string>`,
		`<key>KeepAlive</key>`,
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchDaemon plist missing %q:\n%s", want, plist)
		}
	}
}
