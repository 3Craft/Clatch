package policy

import (
	"net/netip"
	"testing"
)

func TestMacOSFlowPrecedence(t *testing.T) {
	m := &MacOSConfig{
		AllowAWDL: true,
		lan:       []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		direct:    []netip.Prefix{netip.MustParsePrefix("192.168.1.1/32"), netip.MustParsePrefix("203.0.113.1/32")},
		DNSUpstreams: []MacOSDNSUpstream{
			{Address: netip.MustParseAddr("192.168.1.1"), Protocol: "udp", Port: 53},
			{Address: netip.MustParseAddr("203.0.113.2"), Protocol: "tcp", Port: 853},
		},
	}
	c := LoadedConfig{Mode: ModeMacOS, MacOS: m}
	lookup := func(ip string, flow Flow, active []string) Verdict {
		entries, opts, err := c.ExplainData()
		if err != nil {
			t.Fatal(err)
		}
		return c.ForFlow(ExplainFor(netip.MustParseAddr(ip), entries, opts), flow, active)
	}
	for _, tt := range []struct {
		ip       string
		flow     Flow
		tunnels  []string
		decision string
		prefix   string
		allowed  bool
	}{
		{"192.168.1.1", Flow{}, nil, "allow_lan", "192.168.0.0/16", true},
		{"192.168.1.1", Flow{"udp", 53, 52000, "en0"}, nil, "deny_lan_dns", "192.168.0.0/16", false},
		{"192.168.1.1", Flow{"tcp", 853, 0, "en0"}, nil, "deny_lan_dns", "192.168.0.0/16", false},
		{"192.168.1.1", Flow{"udp", 853, 0, ""}, nil, "deny_lan_dns", "192.168.0.0/16", false},
		{"192.168.1.1", Flow{"tcp", 443, 0, "en1"}, nil, "allow_lan", "192.168.0.0/16", true},
		{"192.168.1.1", Flow{"udp", 53, 0, "lo0"}, nil, "allow_loopback", "", true},
		{"192.168.1.1", Flow{"udp", 53, 0, "utun4"}, nil, "conditional", "", false},
		{"192.168.1.1", Flow{"udp", 53, 0, "utun4"}, []string{"utun4"}, "allow_tun", "", true},
		{"192.168.1.1", Flow{"udp", 53, 0, "utun4"}, []string{}, "deny_lan_dns", "192.168.0.0/16", false},
		{"192.168.1.1", Flow{"tcp", 53, 0, "llw0"}, nil, "allow_awdl", "", true},
		{"203.0.113.2", Flow{}, nil, "conditional", "", false},
		{"203.0.113.2", Flow{"tcp", 853, 0, ""}, nil, "allow_dns_upstream", "", true},
		{"203.0.113.2", Flow{"udp", 853, 0, ""}, nil, "deny_egress", "", false},
		{"203.0.113.2", Flow{"tcp", 53, 0, "en1"}, nil, "deny_egress", "", false},
		{"203.0.113.1", Flow{"tcp", 53, 0, "en1"}, nil, "allow_direct", "203.0.113.1/32", true},
		{"255.255.255.255", Flow{"udp", 67, 0, "en0"}, nil, "conditional", "", false},
		{"255.255.255.255", Flow{"udp", 67, 68, "en0"}, nil, "allow_dhcp", "", true},
		{"255.255.255.255", Flow{"udp", 67, 68, "awdl0"}, nil, "allow_dhcp", "", true},
		{"255.255.255.255", Flow{"udp", 67, 0, "awdl0"}, nil, "allow_awdl", "", true},
		{"255.255.255.255", Flow{"udp", 67, 67, "en0"}, nil, "deny_egress", "", false},
		{"203.0.113.2", Flow{"udp", 67, 68, ""}, nil, "deny_egress", "", false},
		{"2001:db8::1", Flow{"tcp", 443, 0, "en0"}, nil, "deny_ipv6", "", false},
		{"::1", Flow{"tcp", 443, 0, "lo0"}, nil, "allow_loopback", "", true},
		{"::1", Flow{}, nil, "conditional", "", false},
	} {
		got := lookup(tt.ip, tt.flow, tt.tunnels)
		if got.Decision != tt.decision || got.MatchedPrefix != tt.prefix || got.AllowedDirect != tt.allowed ||
			got.LANDNSRestricted != (tt.decision == "allow_lan" && tt.flow.Protocol == "") || got.Explanation == "" {
			t.Errorf("%+v: %+v", tt, got)
		}
	}
	m.BlockLANDNS = BoolPtr(false)
	if got := lookup("192.168.1.1", Flow{"udp", 53, 0, "en0"}, nil); got.Decision != "allow_lan" {
		t.Fatal(got)
	}
	m.TUN.Device = "utun3"
	if got := lookup("203.0.113.2", Flow{Interface: "utun3"}, nil); got.Decision != "allow_tun" {
		t.Fatal(got)
	}
	m.AllowDHCP = BoolPtr(false)
	if got := lookup("255.255.255.255", Flow{"udp", 67, 68, "en0"}, nil); got.Decision != "deny_egress" {
		t.Fatal(got)
	}
}

func TestLinuxFlowScope(t *testing.T) {
	single := LoadedConfig{Mode: ModeSingleArm, Single: &Config{Interface: "eth0"}}
	routed := LoadedConfig{Mode: ModeRouted, Routed: &RoutedConfig{Uplinks: []Uplink{{Device: "eth1"}}}}
	probe := Verdict{Address: "192.0.2.42", Decision: "allow_diagnostic"}
	dhcp := Verdict{Address: "255.255.255.255", Decision: "deny_egress"}
	if got := single.ForFlow(probe, Flow{"tcp", 443, 0, "eth0"}, nil); got.Decision != "deny_egress" {
		t.Fatal(got)
	}
	if got := single.ForFlow(probe, Flow{Interface: "eth1"}, nil); got.Decision != "out_of_scope" {
		t.Fatal(got)
	}
	if got := routed.ForFlow(dhcp, Flow{"udp", 67, 68, "eth1"}, nil); got.Decision != "allow_dhcp" {
		t.Fatal(got)
	}
	if got := routed.ForFlow(dhcp, Flow{"udp", 67, 68, "eth0"}, nil); got.Decision != "out_of_scope" {
		t.Fatal(got)
	}
	if got := routed.ForFlow(dhcp, Flow{}, nil); got.Decision != "conditional" {
		t.Fatal(got)
	}
}

func TestParseFlowValidation(t *testing.T) {
	for _, bad := range [][4]string{
		{"tcp", "", "", ""}, {"", "80", "", ""}, {"TCP", "0", "", ""}, {"udp", "65536", "", ""},
		{"udp", "053", "", ""}, {"tcp", "53", "0", ""}, {"icmp", "53", "", ""}, {"", "", "+1", ""},
		{"udp", "53", "", "--live"}, {"tcp", "443", "", "../path"}, {"tcp", "443", "", "en0\n"},
	} {
		if _, err := ParseFlow(bad[0], bad[1], bad[2], bad[3]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if f, err := ParseFlow("TCP", "65535", "1", "utun12"); err != nil || f != (Flow{"tcp", 65535, 1, "utun12"}) {
		t.Fatalf("%+v, %v", f, err)
	}
}
