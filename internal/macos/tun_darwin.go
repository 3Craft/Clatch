//go:build darwin

package macos

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"clatch-gateway/internal/policy"
)

// TUNInterfaceInfo describes an active utun interface on macOS.
type TUNInterfaceInfo struct {
	Name    string   `json:"name"`
	Addrs   []string `json:"addrs"`
	Matched bool     `json:"matched"`
}

// ListUTUNInterfaces returns all UP utun* interfaces along with their IPv4 addresses.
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
			for _, prefix := range matchPrefixes {
				if prefix.Contains(addr) {
					matched = true
				}
			}
		}
		out = append(out, TUNInterfaceInfo{
			Name:    iface.Name,
			Addrs:   v4s,
			Matched: matched,
		})
	}
	slices.SortFunc(out, func(a, b TUNInterfaceInfo) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// DetectTUNDevices returns the active trusted proxy TUN interface name(s) for cfg.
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

// DetectDefaultClashVergeConfig returns the Clash Verge Rev runtime YAML path if it exists.
func DetectDefaultClashVergeConfig() string {
	home := effectiveUserHome()
	if home == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(home, "Library", "Application Support", "io.github.clash-verge-rev.clash-verge-rev", "clash-verge.yaml"),
		filepath.Join(home, ".config", "mihomo", "config.yaml"),
		filepath.Join(home, ".config", "clash", "config.yaml"),
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

// DetectDefaultGeoIPFile returns the Clash Verge Rev / Mihomo geoip.dat path if it exists.
func DetectDefaultGeoIPFile() string {
	home := effectiveUserHome()
	if home == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(home, "Library", "Application Support", "io.github.clash-verge-rev.clash-verge-rev", "geoip.dat"),
		filepath.Join(home, ".config", "mihomo", "geoip.dat"),
		filepath.Join(home, ".config", "clash", "geoip.dat"),
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}

func effectiveUserHome() string {
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
			return u.HomeDir
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// DetectPrimaryIPv4Network returns the default IPv4 route interface, host CIDR, gateway, and subnet CIDR.
func DetectPrimaryIPv4Network() (ifaceName, hostCIDR, gateway, lanCIDR string) {
	out, err := exec.Command("/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return "", "", "", ""
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "interface":
				ifaceName = v
			case "gateway":
				gateway = v
			}
		}
	}
	if ifaceName == "" {
		return "", "", gateway, ""
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ifaceName, "", gateway, ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ifaceName, "", gateway, ""
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
			hostCIDR = p.String()
			lanCIDR = p.Masked().String()
			break
		}
	}
	return ifaceName, hostCIDR, gateway, lanCIDR
}

func runCommandOutput(stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = bytes.NewBufferString(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.Bytes(), &commandError{name: name, args: args, msg: msg, err: err}
		}
		return stdout.Bytes(), err
	}
	return stdout.Bytes(), nil
}

type commandError struct {
	name string
	args []string
	msg  string
	err  error
}

func (e *commandError) Error() string {
	return e.name + " " + strings.Join(e.args, " ") + ": " + e.msg
}

func (e *commandError) Unwrap() error {
	return e.err
}
