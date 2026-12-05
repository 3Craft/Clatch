package diagnostic

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var physicalInterface = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,14}$`)

func diagnosticArgs(kind, iface string, args []string) ([]string, string, error) {
	families := "AF_INET AF_INET6 AF_UNIX"
	switch kind {
	case "ping":
		if !physicalInterface.MatchString(iface) || iface == "lo" {
			return nil, "", fmt.Errorf("invalid physical interface for IPv4 ping")
		}
		for _, arg := range args {
			if arg == "--" {
				break
			}
			if arg == "-6" || strings.HasPrefix(arg, "-I") || strings.HasPrefix(arg, "-m") {
				return nil, "", fmt.Errorf("IPv4 gateway ping fixes the interface and socket routing")
			}
		}
		return append([]string{"/usr/bin/ping", "-4", "-I", iface}, args...), families + " AF_NETLINK", nil
	case "traceroute":
		bin := "/usr/bin/traceroute.db"
		if _, err := os.Stat(bin); err != nil {
			bin = "/usr/bin/traceroute"
		}
		command := []string{bin}
		explicit := false
		for _, arg := range args {
			if arg == "--" {
				break
			}
			if arg == "--fwmark" || strings.HasPrefix(arg, "--fwmark=") {
				explicit = true
			}
		}
		if !explicit {
			command = append(command, "--fwmark=128")
		}
		return append(command, args...), families, nil
	default:
		return nil, "", fmt.Errorf("unknown gateway diagnostic %q", kind)
	}
}
