//go:build darwin

package macos

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
)

func TestRealPFctlSyntaxValidation(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.10/32","203.0.113.0/24","223.5.5.5/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		allowLAN  bool
		blockDNS  bool
		allowAWDL bool
		tuns      []string
	}{
		{name: "default_with_tun", allowLAN: true, blockDNS: true, allowAWDL: false, tuns: []string{"utun1024"}},
		{name: "fail_closed_no_tun", allowLAN: true, blockDNS: true, allowAWDL: false, tuns: nil},
		{name: "strict_no_lan_with_awdl", allowLAN: false, blockDNS: false, allowAWDL: true, tuns: []string{"utun4", "utun1024"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := policy.MacOSConfig{
				Schema:      1,
				Platform:    "macos",
				Policy:      polPath,
				AllowLAN:    policy.BoolPtr(tc.allowLAN),
				BlockLANDNS: policy.BoolPtr(tc.blockDNS),
				AllowAWDL:   tc.allowAWDL,
				DNSUpstreams: []policy.MacOSDNSUpstream{
					{Address: netip.MustParseAddr("192.0.2.53"), Protocol: "tcp", Port: 853},
					{Address: netip.MustParseAddr("192.0.2.53"), Protocol: "udp", Port: 53},
				},
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			rules, err := firewall.RenderMacOSPF(cfg, tc.tuns, "")
			if err != nil {
				t.Fatalf("RenderMacOSPF: %v", err)
			}
			if err := CheckPFSyntax(rules); err != nil {
				t.Fatalf("pfctl syntax check failed for %s:\n%s\nerror: %v", tc.name, rules, err)
			}
		})
	}

	mainRules := firewall.RenderMacOSMainPF("work.ontology.clatch.guard", "")
	if err := CheckPFSyntax(mainRules); err != nil {
		t.Fatalf("pfctl syntax check failed for main wrapper:\n%s\nerror: %v", mainRules, err)
	}
}

func TestParseLabelStatsAndExtractTUNs(t *testing.T) {
	sample := `
allow_loopback 120 80 6400 40 3200 40 3200 12
allow_tun 500 450 250000 200 100000 250 150000 30
allow_ndp 10 4 256 2 128 2 128 0
allow_ndp 5 2 128 1 64 1 64 0
deny_destination 15 15 900 0 0 15 900 0
`
	stats := ParseLabelStats(sample)
	if stats["allow_tun"].Packets != 450 || stats["allow_tun"].Bytes != 250000 {
		t.Fatalf("unexpected allow_tun stats: %+v", stats["allow_tun"])
	}
	if stats["allow_ndp"].Packets != 6 || stats["allow_ndp"].Evaluations != 15 {
		t.Fatalf("expected aggregated allow_ndp stats, got %+v", stats["allow_ndp"])
	}
	if stats["deny_destination"].Packets != 15 {
		t.Fatalf("unexpected deny_destination stats: %+v", stats["deny_destination"])
	}

	rules := []string{
		`pass quick on lo0 all flags S/SA keep state label "allow_loopback"`,
		`pass quick on utun1024 all flags S/SA keep state label "allow_tun"`,
		`pass quick on utun3 all flags S/SA keep state label "allow_tun"`,
		`block drop out log quick inet all label "deny_destination"`,
	}
	got := extractAnchorTUNs(rules)
	if !slices.Equal(got, []string{"utun1024", "utun3"}) {
		t.Fatalf("unexpected extracted TUNs: %v", got)
	}
}

func TestEnsurePFLogInterfaceValidation(t *testing.T) {
	if err := EnsurePFLogInterface("en0"); err == nil {
		t.Fatalf("expected en0 to be rejected as pflog interface")
	}
	if err := EnsurePFLogInterface("pflog0;rm"); err == nil {
		t.Fatalf("expected invalid pflog name to be rejected")
	}
}
