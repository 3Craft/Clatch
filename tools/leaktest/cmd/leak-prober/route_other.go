//go:build !darwin

package main

import (
	"context"
	"net"
	"strings"
)

func lookupRouteIface(_ context.Context, _ string) string {
	return "unknown"
}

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
		if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "docker") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
				out = append(out, name)
				break
			}
		}
	}
	return out
}
