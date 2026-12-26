//go:build linux

package gateway

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

const routedQuarantineFingerprint = "/var/run/clatch-routed-quarantine.sha256"

func allowAbsentUplink(cfg policy.RoutedConfig) bool {
	return cfg.Handoff.EffectiveMode() != policy.HandoffModeDisabled
}

func routedQuarantineEnabled(cfg policy.RoutedConfig) bool {
	return cfg.Handoff.EffectiveMode() == policy.HandoffModeActive && cfg.Handoff.HandoverConfirmed
}

// A running coordinator may outlive a config change or a new pause lease.
// Recheck both under the routed lock before allowing any active handoff.
func authorizeRoutedQuarantine(cfg policy.RoutedConfig, path string) error {
	if !routedQuarantineEnabled(cfg) {
		return fmt.Errorf("routed quarantine requires active handoff and confirmed handover")
	}
	insp, err := pause.Inspect(pause.LocationsFor(policy.ModeRouted, path, ""), time.Now())
	if err != nil {
		return fmt.Errorf("inspect pause before routed quarantine: %w", err)
	}
	if insp.Active {
		return pause.ActiveError(insp)
	}
	return nil
}

func routedUplinkPresence(u policy.Uplink, lookup func(string) (int, error)) UplinkStatus {
	item := UplinkStatus{Network: u.Network, Device: u.Device}
	index, err := lookup(u.Device)
	switch {
	case err != nil:
		item.GuardState = UplinkGuardUnprotected
		item.Error = err.Error()
	case index == 0:
		item.GuardState = UplinkGuardAbsent
		item.Error = errUplinkAbsent.Error()
	default:
		item.Present = true
		item.Ifindex = index
	}
	return item
}

// Caller holds the routed lock. Evaluate shared rules and per-uplink guards
// concurrently on multi-core gateways, while computing target protection and
// quarantine membership from the exact same verification snapshot.
func inspectRoutedTargetLocked(cfg policy.RoutedConfig, target policy.Uplink, enforce bool, prepareErr error) (RoutedTargetVerification, error) {
	entries := guard.FromRuleSet(cfg.PolicyEntries())
	var (
		common  RoutedCommonStatus
		results = make(map[string]UplinkStatus, len(cfg.Uplinks))
		mu      sync.Mutex
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		common = checkRoutedCommon(cfg)
	}()

	// Verify per-uplink TCX/netifd state concurrently with nftables check.
	// Common OK is applied deterministically below so results match sequential verification.
	assumedCommon := RoutedCommonStatus{OK: true, NFTVerified: true, OffloadClean: true}
	toCheck := []policy.Uplink{target}
	if enforce && routedQuarantineEnabled(cfg) {
		toCheck = cfg.Uplinks
	}
	for _, u := range toCheck {
		wg.Add(1)
		go func(uplink policy.Uplink) {
			defer wg.Done()
			st := verifySingleUplinkLocked(cfg, entries, assumedCommon, uplink)
			mu.Lock()
			results[uplink.Device] = st
			mu.Unlock()
		}(u)
	}
	wg.Wait()

	return evaluateRoutedTarget(cfg, target, common, enforce, prepareErr, func(u policy.Uplink) UplinkStatus {
		st, ok := results[u.Device]
		if !ok {
			st = verifySingleUplinkLocked(cfg, entries, common, u)
		}
		return confirmRoutedUplink(st, common, lookupInterfaceIndex)
	}, applyQuarantineDevices)
}

// A fast per-device check may finish well before the shared checks. Never
// release a reused or newly appeared device name based on that earlier result.
func confirmRoutedUplink(st UplinkStatus, common RoutedCommonStatus, lookup func(string) (int, error)) UplinkStatus {
	if !common.OK && st.Present {
		st.Error = strings.Join(common.Issues, "; ")
	} else if st.Verified || st.GuardState == UplinkGuardAbsent {
		current, err := lookup(st.Device)
		if err == nil && current == st.Ifindex {
			return st
		}
		st.Error = fmt.Sprintf("ifindex changed during guard checks: %d to %d", st.Ifindex, current)
		if err != nil {
			st.Error = err.Error()
		}
	} else {
		return st
	}
	st.Verified, st.GuardState = false, UplinkGuardUnprotected
	st.Link, st.Stats = nil, nil
	return st
}

func evaluateRoutedTarget(cfg policy.RoutedConfig, target policy.Uplink, common RoutedCommonStatus, enforce bool, prepareErr error,
	verify func(policy.Uplink) UplinkStatus, apply func([]string) error) (RoutedTargetVerification, error) {
	res := RoutedTargetVerification{Common: common, Target: verify(target)}
	switch {
	case prepareErr != nil:
		res.Reason = prepareErr.Error()
	case !common.OK:
		res.Reason = strings.Join(common.Issues, "; ")
	case !res.Target.Verified:
		res.Reason = res.Target.Error
		if res.Reason == "" {
			res.Reason = fmt.Sprintf("uplink %s (%s) is %s", target.Network, target.Device, res.Target.GuardState)
		}
	default:
		res.Protected = true
	}
	if !enforce || !routedQuarantineEnabled(cfg) {
		return res, nil
	}

	// nft replaces the complete table atomically. Never pass a single-device
	// delta: an unrelated failure or recovery must not release an unsafe peer.
	// A shared failure covers even unplugged names until the next prepare.
	var blocked []string
	for _, u := range cfg.Uplinks {
		if !common.OK || (u == target && prepareErr != nil) {
			blocked = append(blocked, u.Device)
			continue
		}
		st := res.Target
		if u != target {
			st = verify(u)
		}
		if !st.Verified && st.GuardState != UplinkGuardAbsent {
			blocked = append(blocked, u.Device)
		}
	}
	if err := apply(blocked); err != nil {
		res.Protected = false
		err = fmt.Errorf("sync routed quarantine: %w", err)
		res.Reason = strings.TrimSpace(res.Reason + " " + err.Error())
		return res, err
	}
	res.Quarantined = slices.Contains(blocked, target.Device)
	return res, nil
}

// Avoid resetting counters on identical events. Confirm both the desired
// rules and the live table fingerprint before skipping an update.
func applyQuarantineDevices(devices []string) error {
	return syncQuarantineTable(devices, routedQuarantineFingerprint)
}

func syncQuarantineTable(devices []string, fingerprint string) error {
	const table = firewall.RoutedQuarantineTableName
	if len(devices) == 0 {
		present, err := firewall.TableExists("inet", table)
		if err != nil {
			return err
		}
		if present {
			if err := firewall.DeleteTable(table); err != nil {
				return err
			}
		}
		if err := os.Remove(fingerprint); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	rules, err := firewall.RenderRoutedQuarantine(devices)
	if err != nil {
		return err
	}
	if err := firewall.VerifyTable(table, rules, fingerprint); err == nil {
		return nil
	}
	return firewall.ApplyTable(table, rules, "", fingerprint)
}
