//go:build darwin

package main

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"strings"
	"time"
)

// lookupRouteIface queries macOS's routing table for the outbound interface toward targetIP.
func lookupRouteIface(ctx context.Context, targetIP string) string {
	cctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/sbin/route", "-n", "get", targetIP).Output()
	if err != nil {
		return "unknown"
	}
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		trimmed := strings.TrimSpace(string(line))
		if strings.HasPrefix(trimmed, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "interface:"))
		}
	}
	return "unknown"
}

// discoverBypassInterfaces returns active, non-loopback, non-TUN interfaces that hold
// an IPv4 address (e.g. en0, en5) so IP_BOUND_IF probes can try to bypass TUN routing.
func discoverBypassInterfaces(explicit []string) []string {
	if len(explicit) > 0 {
		return explicit
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := iface.Name
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "lo") ||
			strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw") ||
			strings.HasPrefix(name, "anpi") || strings.HasPrefix(name, "ap") ||
			strings.HasPrefix(name, "bridge") || strings.HasPrefix(name, "gif") ||
			strings.HasPrefix(name, "stf") {
			continue
		}
		if hasIPv4Addr(iface) {
			out = append(out, name)
		}
	}
	return out
}

func hasIPv4Addr(iface net.Interface) bool {
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}
