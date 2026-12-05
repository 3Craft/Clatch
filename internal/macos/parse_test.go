package macos

import (
	"net/netip"
	"slices"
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
