package deploy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

func parseDefaultRoute(raw []byte, ifaceName, upstream string) error {
	var routes []struct {
		Gateway string `json:"gateway"`
		Device  string `json:"dev"`
	}
	if err := json.Unmarshal(raw, &routes); err != nil {
		return fmt.Errorf("parse default route JSON: %w", err)
	}
	if len(routes) != 1 || routes[0].Device != ifaceName || routes[0].Gateway != upstream {
		return fmt.Errorf("expected a single IPv4 default route matching the static profile")
	}
	return nil
}

func installDropIn(unit string) string {
	return filepath.Join("/etc/systemd/system", unit+".d", "90-clatch.conf")
}

func sysctlKeysFor(iface string, isTUN bool) []string {
	keys := []string{"net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", "net.ipv6.conf.default.forwarding"}
	for _, scope := range []string{"all", "default", iface} {
		if isTUN {
			keys = append(keys, "net.ipv4.conf."+scope+".rp_filter")
		}
		for _, key := range []string{"send_redirects", "accept_redirects", "secure_redirects"} {
			keys = append(keys, "net.ipv4.conf."+scope+"."+key)
		}
		for _, key := range []string{"accept_ra", "accept_redirects"} {
			keys = append(keys, "net.ipv6.conf."+scope+"."+key)
		}
	}
	return keys
}

func gatedInterfaces(text string, profile InstallProfile, gate, sourcePath string) (string, error) {
	if strings.Contains(text, "clatch guard") {
		return "", fmt.Errorf("existing ifupdown guard already present in %s", sourcePath)
	}
	lines := strings.Split(text, "\n")
	start, end := -1, len(lines)
	for i, line := range lines {
		line, _ = strings.CutPrefix(line, "\ufeff")
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "iface" && fields[1] == profile.Interface && fields[2] == "inet" {
			if len(fields) != 4 || fields[3] != "static" || start != -1 {
				return "", fmt.Errorf("expected one matching static ifupdown stanza")
			}
			start = i
		} else if start >= 0 && end == len(lines) && len(fields) != 0 &&
			(fields[0] == "iface" || fields[0] == "mapping" || fields[0] == "auto" ||
				strings.HasPrefix(fields[0], "allow-") || strings.HasPrefix(fields[0], "source")) {
			end = i
		}
	}
	if start == -1 {
		return "", fmt.Errorf("missing static ifupdown stanza for %s", profile.Interface)
	}
	values := make(map[string]string)
	for _, line := range lines[start+1 : end] {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "address" && fields[0] != "netmask" && fields[0] != "gateway" {
			continue
		}
		if len(fields) != 2 || values[fields[0]] != "" {
			return "", fmt.Errorf("ambiguous ifupdown address settings")
		}
		values[fields[0]] = fields[1]
	}
	address := values["address"]
	if !strings.Contains(address, "/") && values["netmask"] != "" {
		bits, err := strconv.Atoi(values["netmask"])
		if err != nil {
			mask := net.ParseIP(values["netmask"]).To4()
			var total int
			bits, total = net.IPMask(mask).Size()
			if total != 32 {
				return "", fmt.Errorf("invalid ifupdown IPv4 netmask")
			}
		}
		address += "/" + strconv.Itoa(bits)
	}
	prefix, err := netip.ParsePrefix(address)
	if err != nil || prefix.String() != profile.Address || values["gateway"] != profile.Gateway {
		return "", fmt.Errorf("ifupdown address or default gateway differs from the profile")
	}
	lines[start] += "\n    pre-up " + gate
	return strings.Join(lines, "\n"), nil
}
