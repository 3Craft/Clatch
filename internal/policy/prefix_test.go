package policy

import (
	"reflect"
	"testing"
)

func TestCanonicalNetworks(t *testing.T) {
	got, err := Parse([]string{
		"::ffff:192.0.2.1/128",
		"10.0.1.0/24",
		"2001:db8::/48",
		"10.0.0.0/24",
		"10.0.1.1/32",
		"2001:db8:0:3::/64",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/23", "::ffff:c000:201/128", "2001:db8::/48"}
	if !reflect.DeepEqual(Strings(got), want) {
		t.Fatalf("canonical networks %v, want %v", Strings(got), want)
	}
}

func TestCanonicalRejectsUnrestrictedCIDRs(t *testing.T) {
	for _, values := range [][]string{
		{"0.0.0.0/0"},
		{"0.0.0.0/1", "128.0.0.0/1"},
		{"10.0.0.1/24"},
		{"10.0.0.0/24", "::/1", "8000::/1"},
	} {
		if _, err := Parse(values); err == nil {
			t.Errorf("unsafe CIDRs accepted: %v", values)
		}
	}
}

func TestIntersectionOfCanonicalPolicies(t *testing.T) {
	a, err := Parse([]string{"10.0.0.0/23", "192.0.2.1/32", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]string{"10.0.0.0/24", "10.0.1.64/26", "192.0.2.2/32", "2001:db8:2::/48"})
	if err != nil {
		t.Fatal(err)
	}
	got := Strings(Intersect(a, b))
	want := []string{"10.0.0.0/24", "10.0.1.64/26", "2001:db8:2::/48"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("intersection %v, want %v", got, want)
	}
}

func TestParseHostsPreservesAdjacentHosts(t *testing.T) {
	got, err := ParseHosts([]string{
		"192.0.2.11/32",
		"192.0.2.10/32",
		"192.0.2.10/32",
		"fe80::1/128",
		"fe80::/128",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.10/32", "192.0.2.11/32", "fe80::/128", "fe80::1/128"}
	if !reflect.DeepEqual(Strings(got), want) {
		t.Fatalf("host prefixes %v, want %v", Strings(got), want)
	}

	for _, bad := range [][]string{
		{"192.0.2.10/31"},
		{"192.0.2.0/24"},
		{"192.0.2.1/24"},
		{"0.0.0.0/0"},
	} {
		if _, err := ParseHosts(bad); err == nil {
			t.Errorf("non-host CIDR accepted: %v", bad)
		}
	}

	cfg := Config{
		Interface:      "eth0",
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/test",
		ApprovedPolicy: "/etc/clatch/approved.json",
		LAN:            []string{"192.0.2.0/24"},
		Local:          []string{"192.0.2.10/32", "192.0.2.11/32"},
		Proxy: &Proxy{
			Kind: "generic", Mode: "tproxy", Service: "proxy.service", TPROXYPort: 12345,
			PolicySource: "/etc/clatch/source-policy.json", DNSAddress: "127.0.0.1", DNSPort: 53,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Config.Validate rejected adjacent local hosts: %v", err)
	}
	if gotLocal := Strings(cfg.LocalPrefixes); !reflect.DeepEqual(gotLocal, []string{"192.0.2.10/32", "192.0.2.11/32"}) {
		t.Fatalf("LocalPrefixes = %v, want [192.0.2.10/32 192.0.2.11/32]", gotLocal)
	}
}
