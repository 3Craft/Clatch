//go:build linux

package openwrt

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// Reload atomically updates active TCX eBPF LPM maps on all attached OpenWrt uplinks
// and refreshes the clatch_routed_wan nftables table from the current policy.json.
func Reload(configPath string) (ReloadResult, error) {
	if configPath == "" {
		configPath = DefaultConfigPath
	}
	cfg, err := ReadConfig(configPath)
	if err != nil {
		return ReloadResult{}, err
	}
	entries := policy.Config{}.Entries(policy.Approved{Prefixes: cfg.direct})

	var result ReloadResult
	err = system.WithLock(lock, func() error {
		result = ReloadResult{
			Config:         configPath,
			Policy:         cfg.Policy,
			DirectNetworks: len(cfg.direct),
			Uplinks:        make([]ReloadUplinkResult, 0, len(cfg.Uplinks)),
		}

		type attachedTarget struct {
			uplink   Uplink
			pins     string
			previous guard.Policy
		}

		var targets []attachedTarget
		for _, uplink := range cfg.Uplinks {
			pins, pinErr := pinsFor(uplink.Device)
			if pinErr != nil {
				result.Uplinks = append(result.Uplinks, ReloadUplinkResult{
					Network: uplink.Network,
					Device:  uplink.Device,
					Status:  "not_attached",
				})
				continue
			}
			if _, statErr := os.Lstat(filepath.Join(pins, "link")); errors.Is(statErr, os.ErrNotExist) {
				result.Uplinks = append(result.Uplinks, ReloadUplinkResult{
					Network: uplink.Network,
					Device:  uplink.Device,
					Status:  "not_attached",
				})
				continue
			} else if statErr != nil {
				return statErr
			}

			if err := checkNetwork(uplink); err != nil {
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

		if err := firewall.ApplyTable(table, cfg.rules(), "", fingerprint); err != nil {
			rbErr := rollbackBPF()
			if rbErr != nil {
				return fmt.Errorf("apply nftables %s: %v (eBPF rollback failed: %w)", table, err, rbErr)
			}
			return fmt.Errorf("apply nftables %s: %w", table, err)
		}
		result.NFTApplied = true

		for _, t := range targets {
			info, err := verifyUplink(cfg, t.uplink)
			if err != nil {
				return fmt.Errorf("verify uplink %s (%s) after reload: %w", t.uplink.Network, t.uplink.Device, err)
			}
			result.Uplinks = append(result.Uplinks, ReloadUplinkResult{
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

func applyLivePolicyReload(configPath string) (ReloadResult, error) {
	return Reload(configPath)
}
