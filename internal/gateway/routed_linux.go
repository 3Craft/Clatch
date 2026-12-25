//go:build linux

package gateway

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const (
	routedLock              = "/var/lock/clatch-routed.lock"
	routedFingerprint       = "/var/run/clatch-routed-nft.sha256"
	legacyRoutedFingerprint = "/var/run/clatch-openwrt-nft.sha256"

	UplinkGuardVerified    = "verified"
	UplinkGuardAbsent      = "absent"
	UplinkGuardUnprotected = "unprotected"
)

// WAN never grants the single-arm diagnostic exception.
var wanSettings = guard.Settings{DiagnosticUID: 65533}

// WithRoutedLock serializes routed-WAN guard operations.
func WithRoutedLock(action func() error) error {
	return system.WithLock(routedLock, action)
}

// UplinkStatus describes the verification and counter state of one guarded WAN uplink.
type UplinkStatus struct {
	Network    string            `json:"network"`
	Device     string            `json:"device"`
	Present    bool              `json:"present"`
	Ifindex    int               `json:"ifindex,omitempty"`
	GuardState string            `json:"guard_state"`
	Verified   bool              `json:"verified"`
	Link       *guard.LinkInfo   `json:"link,omitempty"`
	Stats      map[string]uint64 `json:"stats,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// RoutedCommonStatus summarizes shared nftables and kernel bypass checks independent of any single uplink.
type RoutedCommonStatus struct {
	OK           bool     `json:"ok"`
	NFTVerified  bool     `json:"nft_verified"`
	OffloadClean bool     `json:"offload_clean"`
	Issues       []string `json:"issues,omitempty"`
}

// RoutedTargetVerification separates shared rules verification from a specific uplink's protection state.
type RoutedTargetVerification struct {
	Common      RoutedCommonStatus `json:"common"`
	Target      UplinkStatus       `json:"target"`
	Protected   bool               `json:"protected"`
	Quarantined bool               `json:"quarantined,omitempty"`
	Reason      string             `json:"reason,omitempty"`
}

// RoutedStatusReport summarizes local routed-WAN configuration and uplink state.
type RoutedStatusReport struct {
	WANPins                WANPinReport       `json:"wan_pins"`
	State                  string             `json:"state"`
	Config                 string             `json:"config"`
	Policy                 string             `json:"policy,omitempty"`
	DirectNetworks         int                `json:"direct_networks,omitempty"`
	LANDevices             []string           `json:"lan_devices,omitempty"`
	ProxyDevice            string             `json:"proxy_device,omitempty"`
	UnmanagedEgressDevices []string           `json:"unmanaged_egress_devices,omitempty"`
	Common                 RoutedCommonStatus `json:"common"`
	Uplinks                []UplinkStatus     `json:"uplinks,omitempty"`
	Warnings               []string           `json:"warnings,omitempty"`
	Issues                 []string           `json:"issues,omitempty"`
}

// PrepareRouted installs nftables and TCX WAN guard before an uplink publishes an address or route.
// While an active pause lease exists, it returns cleanly without re-attaching rules so netifd DHCP
// setup/renew and static uplinks continue operating uninterrupted.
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
		locs := pause.LocationsFor(policy.ModeRouted, path, "")
		if insp, pErr := pause.Inspect(locs, time.Now()); pErr == nil {
			if insp.Active {
				return nil
			}
			if insp.Expired {
				clearPauseNoLock(locs)
			}
		}
		var pErr error
		status, pErr = prepareRoutedLocked(cfg, uplink)
		return pErr
	})
	return status, err
}

func prepareRoutedLocked(cfg policy.RoutedConfig, uplink policy.Uplink) (guard.LinkInfo, error) {
	quarantineOnFailure := func(cause error) (guard.LinkInfo, error) {
		if _, present := lookupInterfaceIndex(uplink.Device); present {
			_ = applyQuarantineDevices([]string{uplink.Device})
		}
		return guard.LinkInfo{}, cause
	}
	if err := checkRoutedNetwork(uplink); err != nil {
		return quarantineOnFailure(err)
	}
	if err := system.MountBPF(); err != nil {
		return quarantineOnFailure(err)
	}
	// Install the independent guard before authorizing the protocol to
	// publish a WAN address, route or DHCP lease.
	if err := applyRoutedTable(cfg); err != nil {
		return quarantineOnFailure(err)
	}
	pins, err := wanPinsFor(uplink.Device)
	if err != nil {
		return quarantineOnFailure(err)
	}
	entries := guard.FromRuleSet(cfg.PolicyEntries())
	if _, err := os.Lstat(filepath.Join(pins, "link")); errors.Is(err, os.ErrNotExist) {
		if _, err := guard.AttachWAN(uplink.Device, "-", pins, entries, wanSettings); err != nil {
			return quarantineOnFailure(err)
		}
	} else if err != nil {
		return quarantineOnFailure(err)
	}
	info, err := verifyRoutedUplink(cfg, uplink)
	if err != nil {
		return quarantineOnFailure(err)
	}
	// Clear this verified device from quarantine while keeping any other unprotected present uplinks blocked.
	common := checkRoutedCommon(cfg)
	_, _ = syncQuarantineLocked(cfg, entries, common)
	// GC is best effort. Its failure must neither bypass verification nor block DHCP.
	if warning := collectPinsLocked(cfg, true).Warning(); warning != "" {
		fmt.Fprintln(os.Stderr, warning)
	}
	return info, nil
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

// VerifyRoutedTarget validates shared rules and one target uplink independently of absent sibling uplinks.
// When enforceQuarantine is true and the target interface is present but unprotected, it installs an
// independent fail-closed drop rule on the target device without touching healthy backup uplinks.
func VerifyRoutedTarget(path, logical, physical string, enforceQuarantine bool) (RoutedTargetVerification, error) {
	cfg, err := policy.ReadRoutedConfig(path)
	if err != nil {
		return RoutedTargetVerification{}, err
	}
	var uplink policy.Uplink
	switch {
	case logical != "" && physical != "":
		uplink, err = cfg.FindUplink(logical, physical)
	case physical != "":
		var ok bool
		uplink, ok = cfg.FindUplinkByDevice(physical)
		if !ok {
			err = fmt.Errorf("unconfigured uplink device %s", physical)
		}
	case logical != "":
		var ok bool
		uplink, ok = cfg.FindUplinkByNetwork(logical)
		if !ok {
			err = fmt.Errorf("unconfigured uplink network %s", logical)
		}
	default:
		err = fmt.Errorf("target uplink network or device is required")
	}
	if err != nil {
		return RoutedTargetVerification{}, err
	}

	var res RoutedTargetVerification
	err = WithRoutedLock(func() error {
		entries := guard.FromRuleSet(cfg.PolicyEntries())
		common := checkRoutedCommon(cfg)
		target := verifySingleUplinkLocked(cfg, entries, common, uplink)
		res = RoutedTargetVerification{
			Common:    common,
			Target:    target,
			Protected: common.OK && target.Verified,
		}
		if !res.Protected {
			switch {
			case !common.OK:
				res.Reason = strings.Join(common.Issues, "; ")
			case target.Error != "":
				res.Reason = target.Error
			default:
				res.Reason = fmt.Sprintf("uplink %s (%s) is %s", uplink.Network, uplink.Device, target.GuardState)
			}
			if enforceQuarantine && target.Present {
				if qErr := applyQuarantineDevices([]string{uplink.Device}); qErr == nil {
					res.Quarantined = true
				} else {
					res.Reason = fmt.Sprintf("%s (quarantine failed: %v)", res.Reason, qErr)
				}
			}
		} else if enforceQuarantine {
			_, _ = syncQuarantineLocked(cfg, entries, common)
		}
		return nil
	})
	return res, err
}

// QuarantineRoutedDevices installs or clears the independent fail-closed quarantine table.
func QuarantineRoutedDevices(devices []string) error {
	return WithRoutedLock(func() error {
		return applyQuarantineDevices(devices)
	})
}

func applyQuarantineDevices(devices []string) error {
	if len(devices) == 0 {
		return firewall.DeleteTable(firewall.RoutedQuarantineTableName)
	}
	rules, err := firewall.RenderRoutedQuarantine(devices)
	if err != nil {
		return err
	}
	return firewall.ApplyRules(rules)
}

func syncQuarantineLocked(cfg policy.RoutedConfig, entries guard.Policy, common RoutedCommonStatus) ([]string, error) {
	var unprotected []string
	for _, u := range cfg.Uplinks {
		st := verifySingleUplinkLocked(cfg, entries, common, u)
		if st.Present && !st.Verified {
			unprotected = append(unprotected, u.Device)
		}
	}
	if err := applyQuarantineDevices(unprotected); err != nil {
		return unprotected, err
	}
	return unprotected, nil
}

// VerifyRoutedAll validates shared rules and all present configured uplinks (caller must hold WithRoutedLock).
// An absent hot-unplugged uplink does not fail verification as long as at least one configured uplink is verified.
func VerifyRoutedAll(cfg policy.RoutedConfig) error {
	common := checkRoutedCommon(cfg)
	if !common.OK {
		return fmt.Errorf("shared routed guard check failed: %s", strings.Join(common.Issues, "; "))
	}
	entries := guard.FromRuleSet(cfg.PolicyEntries())
	verifiedCount := 0
	for _, uplink := range cfg.Uplinks {
		st := verifySingleUplinkLocked(cfg, entries, common, uplink)
		if !st.Present {
			continue
		}
		if !st.Verified {
			return fmt.Errorf("uplink %s (%s): %s", uplink.Network, uplink.Device, st.Error)
		}
		verifiedCount++
	}
	if verifiedCount == 0 {
		return fmt.Errorf("no configured routed-WAN uplinks are present and verified")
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

		// Capture current nftables table and fingerprint before applying so verification failures can roll back both layers.
		prevNFTRules, prevNFTErr := system.Command("", "nft", "list", "table", "inet", firewall.RoutedTableName)
		prevFP, prevFPErr := os.ReadFile(routedFingerprint)
		rollbackNFT := func() error {
			if prevNFTErr != nil || len(prevNFTRules) == 0 {
				return nil
			}
			restore := fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n%s",
				firewall.RoutedTableName, string(prevNFTRules))
			if err := firewall.ApplyRules(restore); err != nil {
				return fmt.Errorf("restore nftables %s: %w", firewall.RoutedTableName, err)
			}
			if prevFPErr == nil {
				if err := system.WriteAtomic(routedFingerprint, prevFP, 0600); err != nil {
					return fmt.Errorf("restore nftables fingerprint %s: %w", routedFingerprint, err)
				}
			}
			return nil
		}

		for _, t := range targets {
			if err := guard.UpdatePolicy(t.pins, entries); err != nil {
				if rbErr := rollbackBPF(); rbErr != nil {
					return errors.Join(
						fmt.Errorf("update eBPF policy on %s (%s): %w", t.uplink.Network, t.uplink.Device, err),
						fmt.Errorf("eBPF rollback failed: %w", rbErr),
					)
				}
				return fmt.Errorf("update eBPF policy on %s (%s): %w", t.uplink.Network, t.uplink.Device, err)
			}
			updated = append(updated, t)
		}

		if err := applyRoutedTable(cfg); err != nil {
			if rbErr := rollbackBPF(); rbErr != nil {
				return errors.Join(
					fmt.Errorf("apply nftables %s: %w", firewall.RoutedTableName, err),
					fmt.Errorf("eBPF rollback failed: %w", rbErr),
				)
			}
			return fmt.Errorf("apply nftables %s: %w", firewall.RoutedTableName, err)
		}
		result.NFTApplied = true

		if err := verifyRoutedTable(cfg); err != nil {
			rbErr := errors.Join(rollbackBPF(), rollbackNFT())
			if rbErr != nil {
				return errors.Join(fmt.Errorf("verify nftables after reload: %w", err), fmt.Errorf("dual-layer rollback failed: %w", rbErr))
			}
			return fmt.Errorf("verify nftables after reload (eBPF and nftables rolled back): %w", err)
		}
		for _, t := range targets {
			info, err := verifyRoutedUplinkTCX(entries, t.uplink)
			if err != nil {
				rbErr := errors.Join(rollbackBPF(), rollbackNFT())
				if rbErr != nil {
					return errors.Join(
						fmt.Errorf("verify uplink %s (%s) after reload: %w", t.uplink.Network, t.uplink.Device, err),
						fmt.Errorf("dual-layer rollback failed: %w", rbErr),
					)
				}
				return fmt.Errorf("verify uplink %s (%s) after reload (eBPF and nftables rolled back): %w", t.uplink.Network, t.uplink.Device, err)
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
	if err := WithRoutedLock(func() error {
		report.WANPins = collectPinsLocked(cfg, false)
		common := checkRoutedCommon(cfg)
		report.Common = common
		if !common.OK {
			report.Issues = append(report.Issues, common.Issues...)
		}
		entries := guard.FromRuleSet(cfg.PolicyEntries())
		verifiedCount := 0
		for _, u := range cfg.Uplinks {
			item := verifySingleUplinkLocked(cfg, entries, common, u)
			switch item.GuardState {
			case UplinkGuardVerified:
				verifiedCount++
			case UplinkGuardAbsent:
				report.Warnings = append(report.Warnings, fmt.Sprintf("%s (%s): uplink device is currently absent", u.Network, u.Device))
			default:
				report.Issues = append(report.Issues, fmt.Sprintf("%s (%s): %s", u.Network, u.Device, item.Error))
			}
			report.Uplinks = append(report.Uplinks, item)
		}
		if verifiedCount == 0 {
			report.Issues = append(report.Issues, "no configured uplinks are present and verified")
		}
		return nil
	}); err != nil {
		return report, err
	}
	if len(report.Issues) > 0 {
		report.State = "degraded"
	}
	return report, nil
}

// RoutedUplinkStats reads per-CPU TCX counters for each present configured routed-WAN uplink.
func RoutedUplinkStats(path string) (map[string]map[string]uint64, error) {
	cfg, err := policy.ReadRoutedConfig(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]uint64, len(cfg.Uplinks))
	for _, u := range cfg.Uplinks {
		if _, present := lookupInterfaceIndex(u.Device); !present {
			continue
		}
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
	if len(out) == 0 {
		return nil, fmt.Errorf("no present routed-WAN uplinks found")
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
	rules, err := firewall.RenderRoutedGuard(cfg)
	if err != nil {
		return err
	}
	if err := firewall.ApplyTable(firewall.RoutedTableName, rules, "", routedFingerprint); err != nil {
		return err
	}
	_ = os.Remove(legacyRoutedFingerprint)
	return nil
}

func verifyRoutedTable(cfg policy.RoutedConfig) error {
	fpPath := routedFingerprint
	if _, statErr := os.Stat(fpPath); errors.Is(statErr, os.ErrNotExist) {
		if _, legacyErr := os.Stat(legacyRoutedFingerprint); legacyErr == nil {
			fpPath = legacyRoutedFingerprint
		}
	}
	rules, err := firewall.RenderRoutedGuard(cfg)
	if err != nil {
		return err
	}
	return firewall.VerifyTable(firewall.RoutedTableName, rules, fpPath)
}

func verifyRoutedUplinkTCX(entries guard.Policy, uplink policy.Uplink) (guard.LinkInfo, error) {
	pins, err := wanPinsFor(uplink.Device)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	status, err := guard.VerifyWAN(uplink.Device, pins)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	if _, err := guard.CheckPolicy(pins, entries, wanSettings); err != nil {
		return guard.LinkInfo{}, err
	}
	return status, nil
}

func verifyRoutedUplink(cfg policy.RoutedConfig, uplink policy.Uplink) (guard.LinkInfo, error) {
	status, err := verifyRoutedUplinkTCX(guard.FromRuleSet(cfg.PolicyEntries()), uplink)
	if err != nil {
		return guard.LinkInfo{}, err
	}
	if err := verifyRoutedTable(cfg); err != nil {
		return guard.LinkInfo{}, err
	}
	return status, nil
}

func lookupInterfaceIndex(iface string) (int, bool) {
	device, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, false
	}
	return device.Index, true
}

func wanPinsFor(iface string) (string, error) {
	device, err := net.InterfaceByName(iface)
	if err != nil {
		return "", err
	}
	return filepath.Join(wanRoot, fmt.Sprintf("clatch-wan-%s-%d", iface, device.Index)), nil
}

func checkRoutedCommon(cfg policy.RoutedConfig) RoutedCommonStatus {
	st := RoutedCommonStatus{NFTVerified: true, OffloadClean: true}
	if err := verifyRoutedTable(cfg); err != nil {
		st.NFTVerified = false
		st.Issues = append(st.Issues, "nftables: "+err.Error())
	}
	if err := checkRoutedGlobalOffload(); err != nil {
		st.OffloadClean = false
		st.Issues = append(st.Issues, "offload: "+err.Error())
	}
	st.OK = st.NFTVerified && st.OffloadClean && len(st.Issues) == 0
	return st
}

func verifySingleUplinkLocked(_ policy.RoutedConfig, entries guard.Policy, common RoutedCommonStatus, u policy.Uplink) UplinkStatus {
	item := UplinkStatus{Network: u.Network, Device: u.Device}
	ifindex, present := lookupInterfaceIndex(u.Device)
	if !present {
		item.Present = false
		item.GuardState = UplinkGuardAbsent
		return item
	}
	item.Present = true
	item.Ifindex = ifindex
	if hasNetifdUCI() {
		if err := checkNetifdUplinkHook(u); err != nil {
			item.GuardState = UplinkGuardUnprotected
			item.Error = err.Error()
			return item
		}
	}
	if err := checkInterfaceClean(u.Device, true); err != nil {
		item.GuardState = UplinkGuardUnprotected
		item.Error = err.Error()
		return item
	}
	info, err := verifyRoutedUplinkTCX(entries, u)
	if err != nil {
		item.GuardState = UplinkGuardUnprotected
		item.Error = err.Error()
		return item
	}
	if info.Ifindex != uint32(ifindex) {
		item.GuardState = UplinkGuardUnprotected
		item.Error = fmt.Sprintf("TCX ifindex mismatch: attached=%d current=%d", info.Ifindex, ifindex)
		return item
	}
	if !common.OK {
		item.GuardState = UplinkGuardUnprotected
		item.Error = strings.Join(common.Issues, "; ")
		return item
	}
	item.GuardState = UplinkGuardVerified
	item.Verified = true
	item.Link = &info
	if pins, pinErr := wanPinsFor(u.Device); pinErr == nil {
		if stats, statsErr := guard.Stats(pins); statsErr == nil {
			item.Stats = stats
		}
	}
	return item
}

func hasNetifdUCI() bool {
	if _, err := exec.LookPath("uci"); err == nil {
		return true
	}
	_, err := os.Stat("/etc/openwrt_release")
	return err == nil
}

func checkNetifdUplinkHook(uplink policy.Uplink) error {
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
	return nil
}

func checkRoutedGlobalOffload() error {
	if hasNetifdUCI() {
		filter, err := system.Command("", "uci", "show", "firewall")
		if err != nil {
			return err
		}
		if err := checkUCIFirewallOffloading(string(filter)); err != nil {
			return err
		}
		if status, err := system.Command("", "ubus", "call", "service", "list", `{"name":"bridger"}`); err != nil {
			return err
		} else if isUbusServiceRunning(status) {
			return fmt.Errorf("bridger acceleration bypasses the guarded routing path")
		}
	}
	kernel, err := system.Command("", "nft", "--json", "list", "ruleset")
	if err != nil {
		return err
	}
	found, err := hasNFTFlowtable(kernel)
	if err != nil {
		return err
	}
	if found {
		return fmt.Errorf("active kernel flowtable bypasses the guarded routing path")
	}
	return nil
}

func checkRoutedNetwork(uplink policy.Uplink) error {
	if hasNetifdUCI() {
		if err := checkNetifdUplinkHook(uplink); err != nil {
			return err
		}
	}
	if err := checkRoutedGlobalOffload(); err != nil {
		return err
	}
	return checkInterfaceClean(uplink.Device, true)
}
