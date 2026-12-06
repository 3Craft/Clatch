//go:build linux

package native

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const (
	captureTable = firewall.NativeCaptureTableName
	dnsTable     = firewall.NativeDNSTableName
	proxyTable   = "v2raya"
	dnsBypass    = "clatch-v2raya-lan-dns-bypass"
)

func InstallCapture(config policy.Config, approved policy.Approved) error {
	var local netip.Addr
	for _, network := range config.LocalPrefixes {
		if network.Addr().Is4() {
			if local.IsValid() {
				return fmt.Errorf("native TUN expects one local IPv4 address")
			}
			local = network.Addr()
		}
	}
	if !local.IsValid() {
		return fmt.Errorf("native TUN needs a local IPv4 address")
	}
	port, err := dnsModulePort(config.NativeConfDir)
	if err != nil {
		return err
	}
	rules, err := firewall.RenderNativeCapture(config, approved, local, port, TUNBypassMark, TUNIPv4)
	if err != nil {
		return err
	}
	if err := firewall.ApplyRules(rules); err != nil {
		return err
	}
	_, err = system.Command("", "sysctl", "-q", "-w", "net.ipv4.conf.tun0.rp_filter=0",
		"net.ipv4.conf.tun0.send_redirects=0", "net.ipv4.conf.tun0.accept_redirects=0")
	return err
}

func RemoveCapture() error {
	return firewall.ApplyRules(fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\nadd table inet %[2]s\ndelete table inet %[2]s\n",
		captureTable, dnsTable))
}

// ConfigureDNS updates only the native manager's managed DNS bypass and the
// Clatch-owned redirect table. The manager keeps ownership of its other rules.
func ConfigureDNS(config policy.Config, enable, check bool) (uint16, error) {
	var port uint16
	if enable {
		var err error
		port, err = dnsModulePort(config.NativeConfDir)
		if err != nil {
			return 0, err
		}
	}
	var rules strings.Builder
	if !config.NativeTUN {
		handles, err := dnsBypassHandles(port != 0)
		if err != nil {
			return 0, err
		}
		for _, handle := range handles {
			fmt.Fprintf(&rules, "delete rule inet %s prerouting handle %d\n", proxyTable, handle)
		}
		if port != 0 {
			fmt.Fprintf(&rules, `insert rule inet %s prerouting meta nfproto ipv4 iifname != "lo" fib daddr type local meta l4proto { tcp, udp } th dport 53 return comment %q`+"\n", proxyTable, dnsBypass)
		}
	}
	fmt.Fprintf(&rules, "add table inet %[1]s\ndelete table inet %[1]s\n", dnsTable)
	rules.WriteString(firewall.RenderNativeDNSRedirect(port))
	if check {
		if err := firewall.CheckRules(rules.String()); err != nil {
			return 0, err
		}
		return port, nil
	}
	if err := firewall.ApplyRules(rules.String()); err != nil {
		return 0, err
	}
	return port, nil
}

func dnsBypassHandles(required bool) ([]uint64, error) {
	exists, err := firewall.TableExists("inet", proxyTable)
	if err != nil {
		return nil, err
	}
	if exists {
		return listDNSBypassHandles()
	}
	if required {
		return nil, fmt.Errorf("v2rayA did not create its TPROXY table")
	}
	return nil, nil
}

func listDNSBypassHandles() ([]uint64, error) {
	data, err := system.Command("", "nft", "--json", "--handle", "list", "chain", "inet", proxyTable, "prerouting")
	if err != nil {
		return nil, err
	}
	var chain struct {
		Objects []struct {
			Rule struct {
				Handle  uint64 `json:"handle"`
				Comment string `json:"comment"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(data, &chain); err != nil {
		return nil, err
	}
	var handles []uint64
	for _, item := range chain.Objects {
		if item.Rule.Comment == dnsBypass {
			if item.Rule.Handle == 0 {
				return nil, fmt.Errorf("managed DNS bypass has no nft rule handle")
			}
			handles = append(handles, item.Rule.Handle)
		}
	}
	return handles, nil
}

func dnsModulePort(confdir string) (uint16, error) {
	data, err := os.ReadFile(filepath.Join(confdir, "config.json"))
	if err != nil {
		return 0, err
	}
	var generated struct {
		DNS struct {
			Listener *struct {
				Address string `json:"listen_addr"`
			} `json:"listener"`
		} `json:"dns_module"`
	}
	if err := json.Unmarshal(data, &generated); err != nil {
		return 0, fmt.Errorf("invalid generated v2rayA DNS configuration")
	}
	if generated.DNS.Listener == nil {
		return 0, nil
	}
	listener, err := netip.ParseAddrPort(generated.DNS.Listener.Address)
	if err != nil || !listener.Addr().Is4() || !listener.Addr().IsUnspecified() || listener.Port() == 0 {
		return 0, fmt.Errorf("native DNS module requires a wildcard IPv4 listener")
	}
	return listener.Port(), nil
}
