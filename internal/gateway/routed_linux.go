//go:build linux

package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const (
	routedLock              = "/var/lock/clatch-routed.lock"
	routedFingerprint       = "/var/run/clatch-routed-nft.sha256"
	legacyRoutedFingerprint = "/var/run/clatch-openwrt-nft.sha256"
)

// WAN never grants the single-arm diagnostic exception.
var wanSettings = guard.Settings{DiagnosticUID: 65533}

// WithRoutedLock serializes routed-WAN guard operations.
func WithRoutedLock(action func() error) error {
	return system.WithLock(routedLock, action)
}

// UplinkStatus describes the verification and counter state of one guarded WAN uplink.
type UplinkStatus struct {
	Network  string            `json:"network"`
	Device   string            `json:"device"`
	Verified bool              `json:"verified"`
	Link     *guard.LinkInfo   `json:"link,omitempty"`
	Stats    map[string]uint64 `json:"stats,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// RoutedStatusReport summarizes local routed-WAN configuration and uplink state.
type RoutedStatusReport struct {
	State                  string         `json:"state"`
	Config                 string         `json:"config"`
	Policy                 string         `json:"policy,omitempty"`
	DirectNetworks         int            `json:"direct_networks,omitempty"`
	LANDevices             []string       `json:"lan_devices,omitempty"`
	ProxyDevice            string         `json:"proxy_device,omitempty"`
	UnmanagedEgressDevices []string       `json:"unmanaged_egress_devices,omitempty"`
	Uplinks                []UplinkStatus `json:"uplinks,omitempty"`
	Issues                 []string       `json:"issues,omitempty"`
}

// PrepareRouted installs nftables and TCX WAN guard before an uplink publishes an address or route.
func PrepareRouted(path, logical, physical string) (guard.LinkInfo, error) {
	cfg, err := policy.ReadRoutedConfig(path)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	uplink, err := cfg.FindUplink(logical, physical)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	var status guard.LinkInfo
	err = WithRoutedLock(func() error {
		if err := checkRoutedNetwork(uplink); err != nil {
			return err
		}
		if err := system.MountBPF(); err != nil {
			return err
		}
		// Install the independent guard before authorizing the protocol to
		// publish a WAN address, route or DHCP lease.
		if err := applyRoutedTable(cfg); err != nil {
			return err
		}
		pins, err := wanPinsFor(uplink.Device)
		if err != nil {
			return err
		}
		entries := guard.FromRuleSet(cfg.PolicyEntries())
		if _, err := os.Lstat(filepath.Join(pins, "link")); errors.Is(err, os.ErrNotExist) {
			if _, err := guard.AttachWAN(uplink.Device, "-", pins, entries, wanSettings); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		status, err = verifyRoutedUplink(cfg, uplink)
		return err
	})
	return status, err
}

// VerifyRoutedUplink checks network prerequisites, TCX program/map state, and nftables for one uplink.
func VerifyRoutedUplink(path, logical, physical string) (guard.LinkInfo, error) {
	cfg, err := policy.ReadRoutedConfig(path)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	uplink, err := cfg.FindUplink(logical, physical)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	var status guard.LinkInfo
	err = WithRoutedLock(func() error {
		if err := checkRoutedNetwork(uplink); err != nil {
			return err
		}
		status, err = verifyRoutedUplink(cfg, uplink)
		return err
	})
	return status, err
}

// VerifyRoutedAll validates all configured uplinks (caller must hold WithRoutedLock).
func VerifyRoutedAll(cfg policy.RoutedConfig) error {
	for _, uplink := range cfg.Uplinks {
		if err := checkRoutedNetwork(uplink); err != nil {
			return err
		}
		if _, err := verifyRoutedUplink(cfg, uplink); err != nil {
			return err
		}
	}
	return nil
}

// ReloadRouted atomically updates active TCX eBPF LPM maps on all attached routed-WAN uplinks
// and refreshes the clatch_routed_wan nftables table from the current policy.json.
func ReloadRouted(configPath string) (policy.ReloadResult, error) {
	if configPath == "" {
		configPath = policy.DefaultConfigPath
	}
	cfg, err := policy.ReadRoutedConfig(configPath)
	if err != nil {
		return policy.ReloadResult{}, err
	}
	entries := guard.FromRuleSet(cfg.PolicyEntries())

	var result policy.ReloadResult
	err = WithRoutedLock(func() error {
		result = policy.ReloadResult{
			Config:         configPath,
			Policy:         cfg.Policy,
			DirectNetworks: len(cfg.DirectPrefixes()),
			Uplinks:        make([]policy.ReloadUplinkResult, 0, len(cfg.Uplinks)),
		}

		type attachedTarget struct {
			uplink   policy.Uplink
			pins     string
			previous guard.Policy
		}

		var targets []attachedTarget
		for _, uplink := range cfg.Uplinks {
			pins, pinErr := wanPinsFor(uplink.Device)
			if pinErr != nil {
				result.Uplinks = append(result.Uplinks, policy.ReloadUplinkResult{
					Network: uplink.Network,
					Device:  uplink.Device,
					Status:  "not_attached",
				})
				continue
			}
			if _, statErr := os.Lstat(filepath.Join(pins, "link")); errors.Is(statErr, os.ErrNotExist) {
				result.Uplinks = append(result.Uplinks, policy.ReloadUplinkResult{
					Network: uplink.Network,
					Device:  uplink.Device,
					Status:  "not_attached",
				})
				continue
			} else if statErr != nil {
				return statErr
			}

			if err := checkRoutedNetwork(uplink); err != nil {
				return fmt.Errorf("uplink %s (%s): %w", uplink.Network, uplink.Device, err)
			}
			if _, err := guard.VerifyWAN(uplink.Device, pins); err != nil {
				return fmt.Errorf("uplink %s (%s): %w", uplink.Network, uplink.Device, err)
			}
			prev, err := guard.ReadActivePolicy(pins)
			if err != nil {
				return fmt.Errorf("read active policy for %s (%s): %w", uplink.Network, uplink.Device, err)
			}
			targets = append(targets, attachedTarget{uplink: uplink, pins: pins, previous: prev})
		}

		if len(targets) == 0 {
			return nil
		}

		updated := make([]attachedTarget, 0, len(targets))
		rollbackBPF := func() error {
			var errs []error
			for _, t := range updated {
				if rbErr := guard.UpdatePolicy(t.pins, t.previous); rbErr != nil {
					errs = append(errs, fmt.Errorf("%s (%s): %w", t.uplink.Network, t.uplink.Device, rbErr))
				}
			}
			return errors.Join(errs...)
		}

		for _, t := range targets {
			if err := guard.UpdatePolicy(t.pins, entries); err != nil {
				rbErr := rollbackBPF()
				if rbErr != nil {
					return fmt.Errorf("update eBPF policy on %s (%s): %v (rollback failed: %w)",
						t.uplink.Network, t.uplink.Device, err, rbErr)
				}
				return fmt.Errorf("update eBPF policy on %s (%s): %w", t.uplink.Network, t.uplink.Device, err)
			}
			updated = append(updated, t)
		}

		if err := applyRoutedTable(cfg); err != nil {
			rbErr := rollbackBPF()
			if rbErr != nil {
				return fmt.Errorf("apply nftables %s: %v (eBPF rollback failed: %w)", firewall.RoutedTableName, err, rbErr)
			}
			return fmt.Errorf("apply nftables %s: %w", firewall.RoutedTableName, err)
		}
		result.NFTApplied = true

		for _, t := range targets {
			info, err := verifyRoutedUplink(cfg, t.uplink)
			if err != nil {
				return fmt.Errorf("verify uplink %s (%s) after reload: %w", t.uplink.Network, t.uplink.Device, err)
			}
			result.Uplinks = append(result.Uplinks, policy.ReloadUplinkResult{
				Network:   t.uplink.Network,
				Device:    t.uplink.Device,
				Status:    "reloaded",
				Ifindex:   info.Ifindex,
				LinkID:    uint32(info.LinkID),
				ProgramID: uint32(info.ProgramID),
			})
		}
		return nil
	})
	return result, err
}

// RoutedStatus collects configuration and per-uplink enforcement status for a routed-WAN gateway.
func RoutedStatus(path string) (RoutedStatusReport, error) {
	report := RoutedStatusReport{Config: path, State: "unknown"}
	cfg, err := policy.ReadRoutedConfig(path)
	if err != nil {
		report.Issues = append(report.Issues, "configuration: "+err.Error())
		return report, err
	}
	report.State = "healthy"
	report.Policy = cfg.Policy
	report.DirectNetworks = len(cfg.DirectPrefixes())
	report.LANDevices = cfg.LANDevices
	report.ProxyDevice = cfg.ProxyDevice
	report.UnmanagedEgressDevices = cfg.UnmanagedEgressDevices
	for _, u := range cfg.Uplinks {
		item := UplinkStatus{Network: u.Network, Device: u.Device}
		if err := checkRoutedNetwork(u); err != nil {
			item.Error = err.Error()
			report.Issues = append(report.Issues, fmt.Sprintf("%s (%s): %v", u.Network, u.Device, err))
			report.Uplinks = append(report.Uplinks, item)
			continue
		}
		info, err := verifyRoutedUplink(cfg, u)
		if err != nil {
			item.Error = err.Error()
			report.Issues = append(report.Issues, fmt.Sprintf("%s (%s): %v", u.Network, u.Device, err))
		} else {
			item.Verified = true
			item.Link = &info
			if pins, pinErr := wanPinsFor(u.Device); pinErr == nil {
				if stats, statsErr := guard.Stats(pins); statsErr == nil {
					item.Stats = stats
				}
			}
		}
		report.Uplinks = append(report.Uplinks, item)
	}
	if len(report.Issues) > 0 {
		report.State = "degraded"
	}
	return report, nil
}

// RoutedUplinkStats reads per-CPU TCX counters for each configured routed-WAN uplink.
func RoutedUplinkStats(path string) (map[string]map[string]uint64, error) {
	cfg, err := policy.ReadRoutedConfig(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]uint64, len(cfg.Uplinks))
	for _, u := range cfg.Uplinks {
		pins, err := wanPinsFor(u.Device)
		if err != nil {
			return nil, fmt.Errorf("uplink %s (%s): %w", u.Network, u.Device, err)
		}
		counters, err := guard.Stats(pins)
		if err != nil {
			return nil, fmt.Errorf("uplink %s (%s): %w", u.Network, u.Device, err)
		}
		out[u.Network+"/"+u.Device] = counters
	}
	return out, nil
}

// AttachedRoutedPins returns bpffs pin directories for all currently attached uplinks.
func AttachedRoutedPins(cfg policy.RoutedConfig) ([]string, error) {
	pinsList := make([]string, 0, len(cfg.Uplinks))
	for _, u := range cfg.Uplinks {
		pins, err := wanPinsFor(u.Device)
		if err != nil {
			continue
		}
		if _, err := os.Lstat(filepath.Join(pins, "link")); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		pinsList = append(pinsList, pins)
	}
	if len(pinsList) == 0 {
		return nil, fmt.Errorf("no attached TCX uplinks found")
	}
	return pinsList, nil
}

func applyRoutedTable(cfg policy.RoutedConfig) error {
	rules := firewall.RenderRoutedGuard(cfg)
	if err := firewall.ApplyTable(firewall.RoutedTableName, rules, "", routedFingerprint); err != nil {
		return err
	}
	_ = os.Remove(legacyRoutedFingerprint)
	return nil
}

func verifyRoutedUplink(cfg policy.RoutedConfig, uplink policy.Uplink) (guard.LinkInfo, error) {
	pins, err := wanPinsFor(uplink.Device)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	status, err := guard.VerifyWAN(uplink.Device, pins)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	entries := guard.FromRuleSet(cfg.PolicyEntries())
	if _, err := guard.CheckPolicy(pins, entries, wanSettings); err != nil {
		return guard.LinkInfo{}, err
	}
	fpPath := routedFingerprint
	if _, statErr := os.Stat(fpPath); errors.Is(statErr, os.ErrNotExist) {
		if _, legacyErr := os.Stat(legacyRoutedFingerprint); legacyErr == nil {
			fpPath = legacyRoutedFingerprint
		}
	}
	if err := firewall.VerifyTable(firewall.RoutedTableName, firewall.RenderRoutedGuard(cfg), fpPath); err != nil {
		return guard.LinkInfo{}, err
	}
	return status, nil
}

func wanPinsFor(iface string) (string, error) {
	device, err := net.InterfaceByName(iface)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("/sys/fs/bpf/clatch-wan-%s-%d", iface, device.Index), nil
}

func hasNetifdUCI() bool {
	if _, err := exec.LookPath("uci"); err == nil {
		return true
	}
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil
}

func checkNetifdUplink(uplink policy.Uplink) error {
	proto, err := system.Command("", "uci", "-q", "get", "network."+uplink.Network+".proto")
	if err != nil {
		return err
	}
	switch strings.TrimSpace(string(proto)) {
	case "clatch_dhcp", "clatch_static":
	default:
		return fmt.Errorf("uplink %s must run Clatch's pre-address protocol hook", uplink.Network)
	}
	configured, err := system.Command("", "uci", "-q", "get", "network."+uplink.Network+".device")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(configured)) != uplink.Device {
		return fmt.Errorf("uplink %s must use configured device %s", uplink.Network, uplink.Device)
	}
	filter, err := system.Command("", "uci", "show", "firewall")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(filter), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && (strings.HasSuffix(key, ".flow_offloading") ||
			strings.HasSuffix(key, ".flow_offloading_hw")) &&
			strings.Trim(value, "'\"") != "0" {
			return fmt.Errorf("disable flow offloading before bringing up a guarded uplink")
		}
	}
	if status, err := system.Command("", "ubus", "call", "service", "list", `{"name":"bridger"}`); err != nil {
		return err
	} else if strings.Contains(string(status), `"running": true`) || strings.Contains(string(status), `"running":true`) {
		return fmt.Errorf("bridger acceleration bypasses the guarded routing path")
	}
	return nil
}

func checkRoutedNetwork(uplink policy.Uplink) error {
	if hasNetifdUCI() {
		if err := checkNetifdUplink(uplink); err != nil {
			return err
		}
	}
	kernel, err := system.Command("", "nft", "--json", "list", "ruleset")
	if err != nil {
		return err
	}
	var nft struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(kernel, &nft); err != nil {
		return err
	}
	for _, object := range nft.Objects {
		if _, found := object["flowtable"]; found {
			return fmt.Errorf("active kernel flowtable bypasses the guarded routing path")
		}
	}
	device, err := system.Command("", "ip", "-j", "-details", "link", "show", "dev", uplink.Device)
	if err != nil {
		return err
	}
	var links []struct {
		Type   string          `json:"link_type"`
		Master string          `json:"master"`
		XDP    json.RawMessage `json:"xdp"`
	}
	if err := json.Unmarshal(device, &links); err != nil {
		return err
	}
	if len(links) != 1 || links[0].Type != "ether" || links[0].Master != "" || len(links[0].XDP) != 0 {
		return fmt.Errorf("guarded uplink must use standalone Ethernet without XDP")
	}
	queue, err := system.Command("", "tc", "-j", "filter", "show", "dev", uplink.Device, "egress")
	if err != nil {
		return err
	}
	var filters []json.RawMessage
	if err := json.Unmarshal(queue, &filters); err != nil {
		return err
	}
	if len(filters) != 0 {
		return fmt.Errorf("unreviewed TC egress filter on %s", uplink.Device)
	}
	return nil
}
