// Package protocol defines the read-only queries shared by the macOS
// desktop and reader without linking the privileged engine into the UI.
package protocol

import (
	"net/netip"
	"strings"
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
