package macos

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestHasUnboundTUNStateRule(t *testing.T) {
	bound := `pass quick on utun4 all flags S/SA keep state (if-bound) label "allow_tun"`
	legacy := `pass quick on utun1024 all flags S/SA keep state label "allow_tun"`
	unrelated := `pass quick on lo0 all flags S/SA keep state label "allow_loopback"`
	if hasUnboundTUNStateRule([]string{bound, unrelated}) {
		t.Fatal("interface-bound TUN and unrelated floating rules should pass")
	}
	if !hasUnboundTUNStateRule([]string{bound, unrelated, legacy}) {
		t.Fatal("expected the legacy floating TUN rule to be detected")
	}
}

func TestExtractAnchorTUNsAndPrefixEquality(t *testing.T) {
	rules := []string{
		`pass quick on utun4 all label "allow_tun"`,
		`pass quick on utun2 all label "allow_tun"`,
		`pass quick on utun4 all label "allow_tun"`,
		`pass quick on en0 all label "allow_lan"`,
	}
	got := extractAnchorTUNs(rules)
	want := []string{"utun2", "utun4"}
	if !slices.Equal(got, want) {
		t.Fatalf("extractAnchorTUNs = %v, want %v", got, want)
	}
	if empty := extractAnchorTUNs(nil); empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}

	a := []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}
	b := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	if !prefixSlicesEqual(a, b) {
		t.Fatal("expected masked prefix slices to be equal")
	}
}

func TestPFOutputParsersAndStatusClassifier(t *testing.T) {
	enabled, err := parsePFEnabled("Status: Enabled for 0 days\nDebug: Urgent\n")
	if err != nil || !enabled {
		t.Fatalf("parsePFEnabled enabled = %v, err=%v", enabled, err)
	}
	disabled, err := parsePFEnabled("Status: Disabled\n")
	if err != nil || disabled {
		t.Fatalf("parsePFEnabled disabled = %v, err=%v", disabled, err)
	}
	if _, err := parsePFEnabled("unexpected output"); err == nil {
		t.Fatal("expected parsePFEnabled to fail without Status line")
	}

	if tok := parseEnablePFToken("pf enabled\nToken : 1234567890\n"); tok != "1234567890" {
		t.Fatalf("parseEnablePFToken = %q, want 1234567890", tok)
	}

	entries, err := parsePFTableEntries("  198.51.100.10\n  10.0.0.0/8\n")
	if err != nil || len(entries) != 2 {
		t.Fatalf("parsePFTableEntries = %v, err=%v", entries, err)
	}

	if !parseMainAnchorAttached("scrub-anchor \"com.apple/*\"\nanchor \"com.clatch.guard\"\n", "com.clatch.guard") {
		t.Fatal("expected anchor to be detected")
	}
	if parseMainAnchorAttached("anchor \"com.apple/*\"\n", "com.clatch.guard") {
		t.Fatal("unexpected anchor match")
	}

	rules := parseAnchorRules("\n pass quick on lo0 \n\n block drop out all \n")
	if len(rules) != 2 || rules[0] != "pass quick on lo0" {
		t.Fatalf("unexpected parseAnchorRules: %v", rules)
	}

	iface, gw := parseRouteDefault("   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n")
	if iface != "en0" || gw != "192.168.1.1" {
		t.Fatalf("parseRouteDefault = (%q, %q), want (en0, 192.168.1.1)", iface, gw)
	}

	if strings.Contains(noTUNWarning(false), "blocked") || !strings.Contains(noTUNWarning(true), "fail-closed") {
		t.Fatal("only verified rules may claim that non-direct traffic is blocked")
	}
	if got := classifyStatus(VerifyReport{}, false); got != "degraded" {
		t.Fatalf("failed PF inspection classified as %q", got)
	}
	if got := classifyStatus(VerifyReport{PFEnabled: false, MainAnchorChecked: true, MainAnchorAttached: false}, false); got != "inactive" {
		t.Fatalf("classifyStatus inactive = %q", got)
	}
	if got := classifyStatus(VerifyReport{PFEnabled: true, Passed: false}, false); got != "degraded" {
		t.Fatalf("classifyStatus degraded = %q", got)
	}
	if got := classifyStatus(VerifyReport{PFEnabled: true, Passed: true}, true); got != "pending" {
		t.Fatalf("classifyStatus pending = %q", got)
	}
	if got := classifyStatus(VerifyReport{PFEnabled: true, Passed: true}, false); got != "healthy" {
		t.Fatalf("classifyStatus healthy = %q", got)
	}

	if !hasUnscopedDHCPRule([]string{
		`pass out quick inet proto udp from any port = 68 to any port = 67 keep state label "allow_dhcp"`,
	}) {
		t.Fatal("expected legacy unscoped DHCP rule (port 67) to be detected")
	}
	if !hasUnscopedDHCPRule([]string{
		`pass out quick inet proto udp from any port = bootpc to any port = bootps keep state label "allow_dhcp"`,
	}) {
		t.Fatal("expected legacy unscoped DHCP rule (bootps) to be detected")
	}
	if hasUnscopedDHCPRule([]string{
		`pass out quick inet proto udp from any port = 68 to <clatch_dhcp4> port = 67 keep state label "allow_dhcp"`,
		`pass in quick inet proto udp from <clatch_dhcp4> port = 67 to any port = 68 keep state label "allow_dhcp"`,
	}) {
		t.Fatal("scoped <clatch_dhcp4> rules must not be flagged as unscoped")
	}
}
