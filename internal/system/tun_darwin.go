package system

import (
	"net"
	"net/netip"
	"slices"
	"strings"
)

type TUNInterfaceInfo struct {
	Name    string   `json:"name"`
	Addrs   []string `json:"addrs"`
	Matched bool     `json:"matched"`
}

func ListUTUNInterfaces(matchPrefixes []netip.Prefix) ([]TUNInterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []TUNInterfaceInfo
	for _, iface := range ifaces {
		if !strings.HasPrefix(iface.Name, "utun") || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var v4s []string
		matched := false
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok {
				continue
			}
			v4s = append(v4s, a.String())
			if !matched {
				for _, prefix := range matchPrefixes {
					if prefix.Contains(addr) {
						matched = true
						break
					}
				}
			}
		}
		out = append(out, TUNInterfaceInfo{Name: iface.Name, Addrs: v4s, Matched: matched})
	}
	slices.SortFunc(out, func(a, b TUNInterfaceInfo) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
