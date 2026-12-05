//go:build linux

package health

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func (t TUNProbeExpectation) verify(check *httpCheck, local, remote netip.AddrPort) error {
	localIP, remoteIP := local.Addr().Unmap(), remote.Addr().Unmap()
	direct := check.Role == "direct"
	if policy.Match(t.Direct, netip.PrefixFrom(remoteIP, 32)) != direct {
		return fmt.Errorf("peer %s does not match the %s role in the TUN policy", remoteIP, check.Role)
	}
	if localIP != t.TUNIPv4 && !(direct && localIP == t.Gateway) {
		return fmt.Errorf("unexpected TUN socket source %s for the %s probe", localIP, check.Role)
	}
	localPort, remotePort := strconv.Itoa(int(local.Port())), strconv.Itoa(int(remote.Port()))
	routeArgs := []string{"-4", "-j", "route", "get", remoteIP.String(), "from", localIP.String(),
		"ipproto", "tcp", "sport", localPort, "dport", remotePort}
	device, reply := t.Tunnel, localIP
	if direct {
		// The OUTPUT rule reroutes approved destinations with the packet mark.
		if t.BypassMark != "" {
			routeArgs = append(routeArgs, "mark", t.BypassMark)
		}
		device, reply = t.Egress, t.Gateway
	}
	raw, err := system.Command("", "ip", routeArgs...)
	if err != nil {
		return err
	}
	var routes []struct {
		Device string `json:"dev"`
	}
	if err := json.Unmarshal(raw, &routes); err != nil {
		return fmt.Errorf("decode TUN route: %w", err)
	}
	if len(routes) != 1 || routes[0].Device != device {
		return fmt.Errorf("expected TUN %s route via %s", check.Role, device)
	}

	// Direct flows can have source NAT. The tunnel flow must keep its source tuple.
	filters := []string{"--reply-src", remoteIP.String(), "--reply-dst", reply.String(),
		"--reply-port-src", remotePort, "--status", "ASSURED"}
	if !direct {
		filters = append(filters, "--reply-port-dst", localPort)
	}
	marks, err := inspectMarks(local, remote, 0, filters...)
	if err != nil {
		return fmt.Errorf("TUN conntrack reply to %s: %w", reply, err)
	}
	check.Marks, check.ReplyDestination = marks, reply
	return nil
}

func inspectMarks(local, remote netip.AddrPort, expected uint32, filters ...string) ([]uint32, error) {
	args := []string{"-L", "-p", "tcp", "-s", local.Addr().Unmap().String(), "-d", remote.Addr().Unmap().String(),
		"--sport", strconv.Itoa(int(local.Port())), "--dport", strconv.Itoa(int(remote.Port()))}
	raw, err := system.Command("", "conntrack", append(args, filters...)...)
	if err != nil {
		return nil, err
	}
	var marks []uint32
	for field := range strings.FieldsSeq(string(raw)) {
		if value, ok := strings.CutPrefix(field, "mark="); ok {
			if mark, err := strconv.ParseUint(value, 10, 32); err == nil {
				marks = append(marks, uint32(mark))
			}
		}
	}
	if !slices.Contains(marks, expected) {
		return marks, fmt.Errorf("expected conntrack mark %d for the probed socket", expected)
	}
	return marks, nil
}
