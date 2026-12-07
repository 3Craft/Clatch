package policy

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestExplainLongestPrefixMatch(t *testing.T) {
	cfg := Config{
		Interface:      "ens18",
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/test",
		ApprovedPolicy: "/etc/clatch/approved-policy.json",
		LAN:            []string{"192.0.2.0/24"},
		Local:          []string{"192.0.2.10/32"},
		Proxy: &Proxy{
			Kind: "sing-box", Mode: "tun", Service: "sing-box.service",
			Binary: "/usr/local/bin/sing-box", Config: "/etc/sing-box/config.json",
			PolicySource: "/etc/clatch/source-policy.json", DNSAddress: "127.0.0.1", DNSPort: 53,
		},
		Diagnostic: &Diagnostic{
			Source:      "192.0.2.20/32",
			Destination: "198.51.100.7/32",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	prefixes, err := Parse([]string{"192.0.2.0/24", "198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	entries := cfg.Entries(Approved{Prefixes: prefixes})

	cases := []struct {
		ip       string
		decision string
		allowed  bool
		prefix   string
	}{
		{"192.0.2.10", "allow_local", true, "192.0.2.10/32"},
		{"192.0.2.50", "allow_lan", true, "192.0.2.0/24"},
		{"198.51.100.42", "allow_direct", true, "198.51.100.0/24"},
		{"198.51.100.7", "allow_direct", true, "198.51.100.7/32"},
		{"1.1.1.1", "deny_egress", false, ""},
		{"2001:db8::1", "deny_ipv6", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			v := Explain(netip.MustParseAddr(tc.ip), entries)
			if v.Decision != tc.decision || v.AllowedDirect != tc.allowed || v.MatchedPrefix != tc.prefix {
				t.Fatalf("Explain(%s) = %+v, want decision=%s allowed=%t prefix=%s",
					tc.ip, v, tc.decision, tc.allowed, tc.prefix)
			}
		})
	}

	// Diagnostic destination outside direct prefixes should only be diagnostic, not direct.
	prefixesOnlyLAN, err := Parse([]string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	diagOnly := cfg.Entries(Approved{Prefixes: prefixesOnlyLAN})
	v := Explain(netip.MustParseAddr("198.51.100.7"), diagOnly)
	if v.Decision != "allow_diagnostic" || v.AllowedDirect {
		t.Fatalf("expected allow_diagnostic without direct flag, got %+v", v)
	}
}

func TestExplainForMacOSAndConfigValidationInvariants(t *testing.T) {
	direct, _ := Parse([]string{"198.51.100.0/24"})
	lan, _ := Parse([]string{"192.168.1.0/24"})
	entries := BuildDirectAndLANEntries(direct, lan, true)

	denied := ExplainFor(netip.MustParseAddr("1.1.1.1"), entries, ExplainOptions{
		Enforcement: EnforcementMacOSPF,
		BlockLANDNS: true,
	})
	if denied.Decision != "deny_egress" || !strings.Contains(denied.Explanation, "blocked by PF") || strings.Contains(denied.Explanation, "nftables") {
		t.Fatalf("unexpected macOS deny explanation: %+v", denied)
	}
	lanVerdict := ExplainFor(netip.MustParseAddr("192.168.1.5"), entries, ExplainOptions{
		Enforcement: EnforcementMacOSPF,
		BlockLANDNS: true,
	})
	if lanVerdict.Decision != "allow_lan" || !strings.Contains(lanVerdict.Explanation, "block_lan_dns") {
		t.Fatalf("expected macOS LAN explanation to mention block_lan_dns, got: %+v", lanVerdict)
	}

	if ValidInterface("lo") {
		t.Fatal("ValidInterface must reject loopback interface lo")
	}
	cfg := Config{
		Interface:      "ens18",
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/test",
		ApprovedPolicy: "/etc/clatch/approved-policy.json",
		LAN:            []string{"192.0.2.0/24"},
		Local:          []string{"192.0.2.10/32"},
		Proxy: &Proxy{
			Kind: "sing-box", Mode: "tun", Service: "sing-box.service",
			Binary: "/usr/local/bin/sing-box", Config: "/etc/sing-box/config.json",
			PolicySource: "/etc/clatch/source-policy.json", DNSAddress: "127.0.0.1", DNSPort: 53,
		},
		ProbeRoutes: []ProbeRoute{{Destination: "0.0.0.0/0", Via: "192.0.2.1"}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Config.Validate to reject unrestricted /0 probe route")
	}
}

func TestExplainMacOSLANPrecedenceAndLinuxLocalIPv6(t *testing.T) {
	// On macOS PF, <clatch_lan4> (including block_lan_dns) is evaluated before <clatch_direct4>,
	// even when policy.json contains a more-specific /32 inside LAN.
	direct, err := Parse([]string{"192.168.1.50/32", "198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	lan, err := Parse([]string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	entries := BuildDirectAndLANEntries(direct, lan, true)
	v := ExplainFor(netip.MustParseAddr("192.168.1.50"), entries, ExplainOptions{
		Enforcement: EnforcementMacOSPF,
		BlockLANDNS: true,
	})
	if v.Decision != "allow_lan" || v.MatchedPrefix != "192.168.1.0/24" || !strings.Contains(v.Explanation, "block_lan_dns") {
		t.Fatalf("macOS LAN precedence mismatch: %+v", v)
	}

	// On Linux dual-layer, ULA (fc00::/7) and link-local (fe80::/10) match approved IPv6 LPM entries.
	linuxEntries := RuleSet{
		netip.MustParsePrefix("fc00::/7"): FlagDirect | FlagLAN,
	}
	ula := Explain(netip.MustParseAddr("fd12:3456::1"), linuxEntries)
	if ula.Decision != "allow_lan" || !ula.AllowedDirect || ula.MatchedPrefix != "fc00::/7" {
		t.Fatalf("Linux ULA should match approved IPv6 LAN entry, got: %+v", ula)
	}
	unmatchedLL := Explain(netip.MustParseAddr("fe80::1"), linuxEntries)
	if unmatchedLL.Decision != "deny_ipv6" || unmatchedLL.AllowedDirect {
		t.Fatalf("unapproved link-local IPv6 should be denied, got: %+v", unmatchedLL)
	}
	macULA := ExplainFor(netip.MustParseAddr("fd12:3456::1"), linuxEntries, ExplainOptions{
		Enforcement: EnforcementMacOSPF,
	})
	if macULA.Decision != "deny_ipv6" || macULA.AllowedDirect {
		t.Fatalf("macOS PF must deny IPv6 regardless of IPv6 entries, got: %+v", macULA)
	}
}

func TestConfigAndSourceOmitEmptyAndPrimitives(t *testing.T) {
	cfg := Config{
		Interface:      "eth0",
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/clatch",
		ApprovedPolicy: "/etc/clatch/approved-policy.json",
		LAN:            []string{"192.168.1.0/24"},
		Local:          []string{"192.168.1.1/32"},
		Proxy: &Proxy{
			Kind: "generic", Mode: "tproxy", Service: "proxy.service", TPROXYPort: 12345,
			PolicySource: "/etc/clatch/source-policy.json", DNSAddress: "127.0.0.1", DNSPort: 53,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"rules_file"`, `"lan_icmp_diagnostic"`, `"probe_routes"`} {
		if strings.Contains(string(rawCfg), forbidden) {
			t.Fatalf("Config JSON should omit empty field %s: %s", forbidden, string(rawCfg))
		}
	}
	rawSrc, err := json.Marshal(Source{Schema: 1, Networks: []string{"1.1.1.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawSrc), `"metadata"`) {
		t.Fatalf("Source JSON should omit nil metadata: %s", string(rawSrc))
	}
	var decoded map[string]any
	if err := DecodeStrictJSON([]byte(`{"schema":1,"networks":["1.1.1.0/24"]}`), &decoded, true); err != nil {
		t.Fatalf("DecodeStrictJSON valid failed: %v", err)
	}
	if err := DecodeStrictJSON([]byte(`{"a":1}{"b":2}`), &decoded, true); err == nil {
		t.Fatal("DecodeStrictJSON must reject trailing JSON data")
	}

	// Verify NormalizePrefixes collapses adjacent prefixes and rejects /0 coverage.
	collapsed, err := NormalizePrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/25"),
		netip.MustParsePrefix("10.0.0.128/25"),
	})
	if err != nil || len(collapsed) != 1 || collapsed[0].String() != "10.0.0.0/24" {
		t.Fatalf("unexpected NormalizePrefixes result: %v err=%v", collapsed, err)
	}
	if _, err := NormalizePrefixes([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
	}); err == nil {
		t.Fatal("NormalizePrefixes must reject whole-family /0 collapse")
	}

	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	if UsableSubnetHost(lan, netip.MustParseAddr("192.168.1.0")) || UsableSubnetHost(lan, netip.MustParseAddr("192.168.1.255")) {
		t.Fatal("UsableSubnetHost must reject network and broadcast addresses")
	}
	if !UsableSubnetHost(lan, netip.MustParseAddr("192.168.1.10")) {
		t.Fatal("UsableSubnetHost must accept host address")
	}
}
