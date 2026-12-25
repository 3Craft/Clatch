//go:build linux

package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

// CaptureHooks decouples gateway pause/resume from internal/capture to avoid circular imports
// and ensure capture lock acquisition never nests inside gateway locks.
type CaptureHooks struct {
	Stop    func() (*pause.SavedCapture, error)
	Restore func(*pause.SavedCapture) error
	Refresh func(configPath string) error
}

func requireRoot(action string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges are required to %s: %w", action, os.ErrPermission)
	}
	return nil
}

func clearPauseNoLock(locs pause.Locations) {
	if prev, err := pause.Inspect(locs, time.Now()); err == nil && prev.State.WatchdogPID > 0 {
		pause.CancelWatchdog(prev.State.WatchdogPID)
	}
	_ = pause.Clear(locs)
}

// PauseSingleArm detaches the Linux single-arm TCX eBPF program and removes inet clatch_guard
// while leaving systemd unit dependencies intact so networking and SSH stay up.
func PauseSingleArm(cfg policy.Config, cfgPath string, opts engine.PauseOptions, hooks CaptureHooks) (engine.PauseReport, error) {
	if err := requireRoot("pause Linux gateway guard"); err != nil {
		return engine.PauseReport{}, err
	}
	if !opts.UntilResume && opts.Duration <= 0 {
		opts.Duration = pause.DefaultDuration
	}

	var (
		stoppedCapture *pause.SavedCapture
		actions        []string
		warnings       []string
	)
	// Stop capture outside WithLock so capture's own lock never deadlocks, and guard stays active during stop.
	if opts.StopCapture && hooks.Stop != nil {
		sc, err := hooks.Stop()
		if err != nil {
			return engine.PauseReport{}, fmt.Errorf("stop active capture: %w", err)
		}
		if sc != nil {
			stoppedCapture = sc
			actions = append(actions, fmt.Sprintf("stopped %s capture", sc.Kind))
		}
	}

	var report engine.PauseReport
	err := WithLock(func() error {
		now := time.Now().UTC()
		locs := pause.LocationsFor(policy.ModeSingleArm, cfgPath, "")
		prev, _ := pause.Inspect(locs, now)
		if prev.State.WatchdogPID > 0 {
			pause.CancelWatchdog(prev.State.WatchdogPID)
		}
		// Preserve previously saved capture metadata if extending an existing pause.
		saved := stoppedCapture
		if saved == nil && prev.Active && prev.State.SavedCapture != nil {
			saved = prev.State.SavedCapture
		}

		st := pause.State{
			Schema:       pause.SchemaVersion,
			Nonce:        pause.NewNonce(),
			Mode:         string(policy.ModeSingleArm),
			ConfigPath:   cfgPath,
			PausedAt:     now.Format(time.RFC3339),
			Persist:      opts.Persist,
			Reason:       opts.Reason,
			StopCapture:  opts.StopCapture || saved != nil,
			SavedCapture: saved,
		}
		if !opts.UntilResume && opts.Duration > 0 {
			st.ExpiresAt = now.Add(opts.Duration).Format(time.RFC3339)
		}
		if _, err := pause.Write(locs, st); err != nil {
			return err
		}

		if _, statErr := os.Lstat(filepath.Join(cfg.Pins, "link")); statErr == nil {
			if err := guard.Detach(cfg.Interface, cfg.Pins); err != nil {
				warnings = append(warnings, fmt.Sprintf("detach TCX on %s: %v", cfg.Interface, err))
			} else {
				actions = append(actions, fmt.Sprintf("detached TCX egress guard on %s (%s)", cfg.Interface, cfg.Pins))
			}
		}
		if err := firewall.DeleteTable(firewall.TableName); err != nil {
			warnings = append(warnings, fmt.Sprintf("delete nftables table inet %s: %v", firewall.TableName, err))
		} else {
			actions = append(actions, fmt.Sprintf("deleted nftables table inet %s", firewall.TableName))
		}
		_ = os.Remove(filepath.Join(filepath.Dir(cfg.ApprovedPolicy), "clatch-nft.sha256"))

		if !opts.UntilResume && opts.Duration > 0 {
			if pid, wErr := pause.StartWatchdog(cfgPath, st.Nonce, opts.Duration); wErr != nil {
				warnings = append(warnings, fmt.Sprintf("auto-resume timer could not be started: %v", wErr))
			} else {
				st.WatchdogPID = pid
				_, _ = pause.Write(locs, st)
				actions = append(actions, fmt.Sprintf("armed auto-resume timer for %s (pid %d)", pause.FormatRemaining(opts.Duration), pid))
			}
		}

		report = engine.PauseReport{
			Mode:           string(policy.ModeSingleArm),
			GuardMode:      "tcx+nftables",
			Config:         cfgPath,
			Paused:         true,
			AlreadyPaused:  prev.Active,
			PausedAt:       st.PausedAt,
			ExpiresAt:      st.ExpiresAt,
			Persist:        st.Persist,
			Reason:         st.Reason,
			CaptureStopped: stoppedCapture != nil,
			WatchdogPID:    st.WatchdogPID,
			Actions:        actions,
			Warnings:       warnings,
		}
		if !opts.UntilResume && opts.Duration > 0 {
			report.Remaining = pause.FormatRemaining(opts.Duration)
		}
		return nil
	})
	return report, err
}

// ResumeSingleArm clears the pause lease, re-attaches TCX + nftables guard, re-binds active native TUN if any,
// and restores any capture mode stopped during pause.
func ResumeSingleArm(cfg policy.Config, cfgPath string, opts engine.ResumeOptions, hooks CaptureHooks) (engine.ResumeReport, error) {
	if err := requireRoot("resume Linux gateway guard"); err != nil {
		return engine.ResumeReport{}, err
	}
	var (
		report       engine.ResumeReport
		savedCapture *pause.SavedCapture
		skipped      bool
	)
	err := WithLock(func() error {
		locs := pause.LocationsFor(policy.ModeSingleArm, cfgPath, "")
		prev, _ := pause.Inspect(locs, time.Now())
		wasPaused := prev.Active || prev.Expired
		if opts.ExpectedNonce != "" {
			if !wasPaused || prev.State.Nonce != opts.ExpectedNonce {
				skipped = true
				report = engine.ResumeReport{
					Mode:      string(policy.ModeSingleArm),
					GuardMode: "tcx+nftables",
					Config:    cfgPath,
					Resumed:   false,
					WasPaused: false,
					Skipped:   true,
				}
				return nil
			}
		}
		if prev.State.WatchdogPID > 0 && opts.ExpectedNonce == "" {
			pause.CancelWatchdog(prev.State.WatchdogPID)
		}
		savedCapture = prev.State.SavedCapture
		if err := pause.Clear(locs); err != nil {
			return err
		}

		if _, err := ensure(cfgPath, cfg.Interface); err != nil {
			return err
		}
		actions := []string{fmt.Sprintf("restored TCX and nftables guard on %s", cfg.Interface)}
		var warnings []string

		report = engine.ResumeReport{
			Mode:      string(policy.ModeSingleArm),
			GuardMode: "tcx+nftables",
			Config:    cfgPath,
			Resumed:   true,
			WasPaused: wasPaused,
			Actions:   actions,
			Warnings:  warnings,
		}
		return nil
	})
	if err != nil || skipped {
		return report, err
	}
	if savedCapture != nil && hooks.Restore != nil {
		if rErr := hooks.Restore(savedCapture); rErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("restore %s capture: %v", savedCapture.Kind, rErr))
		} else {
			report.CaptureRestored = true
			report.Actions = append(report.Actions, fmt.Sprintf("restored %s capture", savedCapture.Kind))
		}
	}
	return report, nil
}

// PauseRouted detaches WAN TCX egress guards and deletes inet clatch_routed_wan on OpenWrt / routed gateways
// without modifying UCI network protocols or netifd scripts.
func PauseRouted(cfg policy.RoutedConfig, cfgPath string, opts engine.PauseOptions, hooks CaptureHooks) (engine.PauseReport, error) {
	if err := requireRoot("pause OpenWrt routed guard"); err != nil {
		return engine.PauseReport{}, err
	}
	if !opts.UntilResume && opts.Duration <= 0 {
		opts.Duration = pause.DefaultDuration
	}

	var (
		stoppedCapture *pause.SavedCapture
		actions        []string
		warnings       []string
	)
	if opts.StopCapture && hooks.Stop != nil {
		sc, err := hooks.Stop()
		if err != nil {
			return engine.PauseReport{}, fmt.Errorf("stop routed TPROXY capture: %w", err)
		}
		if sc != nil {
			stoppedCapture = sc
			actions = append(actions, fmt.Sprintf("stopped %s capture (port %d)", sc.Kind, sc.Port))
		}
	}

	var report engine.PauseReport
	err := WithRoutedLock(func() error {
		now := time.Now().UTC()
		locs := pause.LocationsFor(policy.ModeRouted, cfgPath, "")
		prev, _ := pause.Inspect(locs, now)
		if prev.State.WatchdogPID > 0 {
			pause.CancelWatchdog(prev.State.WatchdogPID)
		}
		saved := stoppedCapture
		if saved == nil && prev.Active && prev.State.SavedCapture != nil {
			saved = prev.State.SavedCapture
		}

		st := pause.State{
			Schema:       pause.SchemaVersion,
			Nonce:        pause.NewNonce(),
			Mode:         string(policy.ModeRouted),
			ConfigPath:   cfgPath,
			PausedAt:     now.Format(time.RFC3339),
			Persist:      opts.Persist,
			Reason:       opts.Reason,
			StopCapture:  opts.StopCapture || saved != nil,
			SavedCapture: saved,
		}
		if !opts.UntilResume && opts.Duration > 0 {
			st.ExpiresAt = now.Add(opts.Duration).Format(time.RFC3339)
		}
		if _, err := pause.Write(locs, st); err != nil {
			return err
		}

		for _, u := range cfg.Uplinks {
			pins, pinErr := wanPinsFor(u.Device)
			if pinErr != nil {
				warnings = append(warnings, fmt.Sprintf("locate pins for %s (%s): %v", u.Network, u.Device, pinErr))
				continue
			}
			if _, statErr := os.Lstat(filepath.Join(pins, "link")); statErr == nil {
				if err := guard.DetachWAN(u.Device, pins); err != nil {
					warnings = append(warnings, fmt.Sprintf("detach WAN TCX on %s (%s): %v", u.Network, u.Device, err))
				} else {
					actions = append(actions, fmt.Sprintf("detached WAN TCX guard on %s (%s)", u.Network, u.Device))
				}
			}
		}
		if err := firewall.DeleteTable(firewall.RoutedTableName); err != nil {
			warnings = append(warnings, fmt.Sprintf("delete nftables table inet %s: %v", firewall.RoutedTableName, err))
		} else {
			actions = append(actions, fmt.Sprintf("deleted nftables table inet %s", firewall.RoutedTableName))
		}
		if routedQuarantineEnabled(cfg) {
			if err := applyQuarantineDevices(nil); err != nil {
				warnings = append(warnings, fmt.Sprintf("clear routed quarantine: %v", err))
			}
		}
		_ = os.Remove(routedFingerprint)
		_ = os.Remove(legacyRoutedFingerprint)

		if !opts.UntilResume && opts.Duration > 0 {
			if pid, wErr := pause.StartWatchdog(cfgPath, st.Nonce, opts.Duration); wErr != nil {
				warnings = append(warnings, fmt.Sprintf("auto-resume timer could not be started: %v", wErr))
			} else {
				st.WatchdogPID = pid
				_, _ = pause.Write(locs, st)
				actions = append(actions, fmt.Sprintf("armed auto-resume timer for %s (pid %d)", pause.FormatRemaining(opts.Duration), pid))
			}
		}

		report = engine.PauseReport{
			Mode:           string(policy.ModeRouted),
			GuardMode:      "tcx+nftables",
			Config:         cfgPath,
			Paused:         true,
			AlreadyPaused:  prev.Active,
			PausedAt:       st.PausedAt,
			ExpiresAt:      st.ExpiresAt,
			Persist:        st.Persist,
			Reason:         st.Reason,
			CaptureStopped: stoppedCapture != nil,
			WatchdogPID:    st.WatchdogPID,
			Actions:        actions,
			Warnings:       warnings,
		}
		if !opts.UntilResume && opts.Duration > 0 {
			report.Remaining = pause.FormatRemaining(opts.Duration)
		}
		return nil
	})
	return report, err
}

// ResumeRouted clears the pause lease, re-attaches WAN TCX guards and nftables across all uplinks,
// and restores any routed TPROXY capture stopped during pause.
func ResumeRouted(cfg policy.RoutedConfig, cfgPath string, opts engine.ResumeOptions, hooks CaptureHooks) (engine.ResumeReport, error) {
	if err := requireRoot("resume OpenWrt routed guard"); err != nil {
		return engine.ResumeReport{}, err
	}
	var (
		report       engine.ResumeReport
		savedCapture *pause.SavedCapture
		skipped      bool
	)
	err := WithRoutedLock(func() error {
		locs := pause.LocationsFor(policy.ModeRouted, cfgPath, "")
		prev, _ := pause.Inspect(locs, time.Now())
		wasPaused := prev.Active || prev.Expired
		if opts.ExpectedNonce != "" {
			if !wasPaused || prev.State.Nonce != opts.ExpectedNonce {
				skipped = true
				report = engine.ResumeReport{
					Mode:      string(policy.ModeRouted),
					GuardMode: "tcx+nftables",
					Config:    cfgPath,
					Resumed:   false,
					WasPaused: false,
					Skipped:   true,
				}
				return nil
			}
		}
		if prev.State.WatchdogPID > 0 && opts.ExpectedNonce == "" {
			pause.CancelWatchdog(prev.State.WatchdogPID)
		}
		savedCapture = prev.State.SavedCapture
		if err := pause.Clear(locs); err != nil {
			return err
		}

		var actions []string
		var warnings []string
		var errs []error
		presentCount := 0
		for _, uplink := range cfg.Uplinks {
			if allowAbsentUplink(cfg) {
				index, lookupErr := lookupInterfaceIndex(uplink.Device)
				if lookupErr == nil && index == 0 {
					warnings = append(warnings, fmt.Sprintf("skipped absent uplink %s (%s) during resume", uplink.Network, uplink.Device))
					continue
				}
				if lookupErr != nil {
					errs = append(errs, lookupErr)
				}
			}
			presentCount++
			if _, pErr := prepareRoutedLocked(cfg, uplink); pErr != nil {
				errs = append(errs, fmt.Errorf("uplink %s (%s): %w", uplink.Network, uplink.Device, pErr))
			} else {
				actions = append(actions, fmt.Sprintf("restored WAN TCX and nftables guard on %s (%s)", uplink.Network, uplink.Device))
			}
		}
		if presentCount == 0 {
			// Ensure shared nftables guard is still restored even if all physical WAN devices are temporarily absent.
			if tErr := applyRoutedTable(cfg); tErr != nil {
				errs = append(errs, fmt.Errorf("apply shared nftables guard: %w", tErr))
			} else {
				actions = append(actions, "restored shared routed-WAN nftables guard (no physical uplinks currently present)")
			}
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
		report = engine.ResumeReport{
			Mode:      string(policy.ModeRouted),
			GuardMode: "tcx+nftables",
			Config:    cfgPath,
			Resumed:   true,
			WasPaused: wasPaused,
			Actions:   actions,
			Warnings:  warnings,
		}
		return nil
	})
	if err != nil || skipped {
		return report, err
	}
	if savedCapture != nil && hooks.Restore != nil {
		if rErr := hooks.Restore(savedCapture); rErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("restore %s capture: %v", savedCapture.Kind, rErr))
		} else {
			report.CaptureRestored = true
			report.Actions = append(report.Actions, fmt.Sprintf("restored %s capture (port %d)", savedCapture.Kind, savedCapture.Port))
		}
	}
	return report, nil
}
