package protocol

import (
	"net/netip"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestQueryRoundTrip(t *testing.T) {
	for _, ip := range []netip.Addr{netip.MustParseAddr("203.0.113.42"), netip.MustParseAddr("abcd:1234:5678:90ab:cdef:1234:5678:90ab")} {
		for _, f := range []policy.Flow{{}, {Interface: "utun5"}, {Protocol: "tcp", Port: 65535, SourcePort: 65535, Interface: strings.Repeat("a", 15)}, {Protocol: "udp", Port: 53}} {
			msg := FlowQuery(ip, f)
			got, flow, ok := ParseQuery(msg)
			if len(msg) > MaxQuery || !ok || got != ip || flow != f {
				t.Errorf("round trip %q: %v %+v %v", msg, got, flow, ok)
			}
			if ip.Is4() && f == (policy.Flow{}) && msg != "explain 203.0.113.42" {
				t.Fatal(msg)
			}
		}
	}
	for _, msg := range []string{"flow 192.0.2.1 - 0 0 -", "flow 192.0.2.1 UDP 53 0 en0", "flow 192.0.2.1 udp 053 0 en0", "flow 192.0.2.1 - 53 0 en0", "flow 192.0.2.1 tcp 443 0 en0\n", "flow 192.0.2.1 tcp 443 0 --json", "flow 192.0.2.1 tcp 443 0 - --live", "flow ::ffff:192.0.2.1 tcp 443 0 en0", "flow fe80::1%en0 udp 53 0 en0", "flow 2001:DB8::1 tcp 443 0 en0", "flow 192.0.2.1 tcp 443 0 " + strings.Repeat("a", 100), "flow host.test udp 53 0 -"} {
		if _, _, ok := ParseQuery(msg); ok {
			t.Errorf("accepted noncanonical request %q", msg)
		}
	}
}
