//go:build darwin

package macos

import (
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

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

func DetectTUNDevices(cfg policy.MacOSConfig) ([]string, error) {
	if cfg.TUN.Device != "" {
		iface, err := net.InterfaceByName(cfg.TUN.Device)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			return nil, nil
		}
		return []string{cfg.TUN.Device}, nil
	}
	list, err := ListUTUNInterfaces(cfg.TUNMatchPrefixes())
	if err != nil {
		return nil, err
	}
	var matched []string
	for _, item := range list {
		if item.Matched {
			matched = append(matched, item.Name)
		}
	}
	return matched, nil
}

func detectProxyAsset(relPaths ...string) string {
	home := effectiveUserHome()
	if home == "" {
		return ""
	}
	dirs := []string{
		filepath.Join(home, "Library", "Application Support", "io.github.clash-verge-rev.clash-verge-rev"),
		filepath.Join(home, ".config", "mihomo"),
		filepath.Join(home, ".config", "clash"),
	}
	for i, dir := range dirs {
		name := relPaths[len(relPaths)-1]
		if i < len(relPaths) {
			name = relPaths[i]
		}
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func DetectDefaultClashVergeConfig() string {
	return detectProxyAsset("clash-verge.yaml", "config.yaml", "config.yaml")
}

func DetectDefaultGeoIPFile() string {
	return detectProxyAsset("geoip.dat")
}

func effectiveUserHome() string {
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			return u.HomeDir
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

func DetectPrimaryIPv4Network() (ifaceName, hostCIDR, gateway, lanCIDR string) {
	out, err := system.CommandStdout("", "/sbin/route", "-n", "get", "default")
	if err != nil {
		return "", "", "", ""
	}
	ifaceName, gateway = parseRouteDefault(string(out))
	if ifaceName == "" {
		return "", "", gateway, ""
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ifaceName, "", gateway, ""
	}
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
			return ifaceName, p.String(), gateway, p.Masked().String()
		}
	}
	return ifaceName, "", gateway, ""
}
