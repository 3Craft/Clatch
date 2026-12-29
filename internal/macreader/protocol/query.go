// Package protocol defines the read-only queries shared by the macOS
// desktop and reader without linking the privileged engine into the UI.
package protocol

import (
	"fmt"
	"net/netip"
	"strings"

	"clatch-gateway/internal/policy"
)

const ExplainPrefix = "explain "

// ExplainAddress accepts a single canonical IPv4 literal, never a host name,
// option or path. Both the socket boundary and the query implementation check it.
func ExplainAddress(action string) (netip.Addr, bool) {
	raw, ok := strings.CutPrefix(action, ExplainPrefix)
	if !ok {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || ip.String() != raw {
		return netip.Addr{}, false
	}
	return ip, true
}

// Extended queries use a separate fixed grammar. Older readers reject them
// rather than returning a generic address verdict for a specific connection.
const MaxQuery = 80

func FlowQuery(ip netip.Addr, f policy.Flow) string {
	if ip.Is4() && f == (policy.Flow{}) {
		return ExplainPrefix + ip.String()
	}
	return fmt.Sprintf("flow %s %s %d %d %s", ip, empty(f.Protocol), f.Port, f.SourcePort, empty(f.Interface))
}

func empty(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func ParseQuery(action string) (netip.Addr, policy.Flow, bool) {
	if ip, ok := ExplainAddress(action); ok {
		return ip, policy.Flow{}, true
	}
	var bad netip.Addr
	if len(action) > MaxQuery || !strings.HasPrefix(action, "flow ") {
		return bad, policy.Flow{}, false
	}
	parts := strings.Split(action, " ")
	if len(parts) != 6 {
		return bad, policy.Flow{}, false
	}
	ip, err := netip.ParseAddr(parts[1])
	if err != nil || ip.Is4In6() || ip.Zone() != "" {
		return bad, policy.Flow{}, false
	}
	for i, absent := range []string{"-", "0", "0", "-"} {
		if parts[i+2] == absent {
			parts[i+2] = ""
		}
	}
	f, err := policy.ParseFlow(parts[2], parts[3], parts[4], parts[5])
	if err != nil || FlowQuery(ip, f) != action {
		return bad, policy.Flow{}, false
	}
	return ip, f, true
}
