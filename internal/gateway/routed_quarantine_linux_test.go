//go:build linux

package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

func handoffGuardConfig() policy.RoutedConfig {
	return policy.RoutedConfig{
		Uplinks: []policy.Uplink{{Network: "usb", Device: "eth2"}, {Network: "wan", Device: "eth0"}},
		Handoff: &policy.UplinkHandoffConfig{Mode: policy.HandoffModeActive, HandoverConfirmed: true},
	}
}

func TestParallelGuardRejectsStaleInterface(t *testing.T) {
	healthy := UplinkStatus{Device: "eth2", Present: true, Ifindex: 7, Verified: true, GuardState: UplinkGuardVerified}
	absent := UplinkStatus{Device: "eth2", GuardState: UplinkGuardAbsent}
	common := RoutedCommonStatus{OK: true}
	for _, tc := range []struct {
		before UplinkStatus
		index  int
		err    error
		want   string
	}{
		{healthy, 7, nil, UplinkGuardVerified},
		{healthy, 8, nil, UplinkGuardUnprotected},
		{healthy, 0, nil, UplinkGuardUnprotected},
		{absent, 0, nil, UplinkGuardAbsent},
		{absent, 8, nil, UplinkGuardUnprotected},
		{absent, 0, errors.New("lookup failed"), UplinkGuardUnprotected},
	} {
		got := confirmRoutedUplink(tc.before, common, func(string) (int, error) { return tc.index, tc.err })
		if got.GuardState != tc.want || got.Verified != (tc.want == UplinkGuardVerified) {
			t.Errorf("before=%+v index=%d result=%+v", tc.before, tc.index, got)
		}
	}
	got := confirmRoutedUplink(healthy, RoutedCommonStatus{Issues: []string{"shared rules failed"}}, nil)
	if got.Verified || got.GuardState != UplinkGuardUnprotected || got.Error != "shared rules failed" {
		t.Fatal(got)
	}
}

func TestQuarantineRequiresExplicitUnpausedHandover(t *testing.T) {
	cfg := handoffGuardConfig()
	path := filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(pause.SetRuntimeDirForTest(t.TempDir()))
	for _, tc := range []struct {
		handoff        *policy.UplinkHandoffConfig
		absenceAllowed bool
	}{
		{nil, false},
		{&policy.UplinkHandoffConfig{HandoverConfirmed: true}, false},
		{&policy.UplinkHandoffConfig{Mode: "disabled", HandoverConfirmed: true}, false},
		{&policy.UplinkHandoffConfig{Mode: "observe", HandoverConfirmed: true}, true},
		{&policy.UplinkHandoffConfig{Mode: "active"}, true},
	} {
		cfg.Handoff = tc.handoff
		if allowAbsentUplink(cfg) != tc.absenceAllowed || authorizeRoutedQuarantine(cfg, path) == nil {
			t.Fatalf("unsafe mode: %+v", tc.handoff)
		}
		if _, err := evaluateRoutedTarget(cfg, cfg.Uplinks[0], RoutedCommonStatus{}, true, errors.New("prepare"),
			func(policy.Uplink) UplinkStatus { return UplinkStatus{} },
			func([]string) error { t.Fatal("wrote quarantine in inactive mode"); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	cfg = handoffGuardConfig()
	if err := authorizeRoutedQuarantine(cfg, path); err != nil {
		t.Fatal(err)
	}
	if _, err := evaluateRoutedTarget(cfg, cfg.Uplinks[0], RoutedCommonStatus{}, false, nil,
		func(policy.Uplink) UplinkStatus { return UplinkStatus{} },
		func([]string) error { t.Fatal("observation modified quarantine"); return nil }); err != nil {
		t.Fatal(err)
	}
	loc := pause.LocationsFor(policy.ModeRouted, path, "")
	for _, persist := range []bool{false, true} {
		if _, err := pause.Write(loc, pause.State{Persist: persist}); err != nil {
			t.Fatal(err)
		}
		if err := authorizeRoutedQuarantine(cfg, path); !errors.Is(err, pause.ErrPaused) {
			t.Fatalf("active lease was ignored: %v", err)
		}
	}
	if err := os.WriteFile(loc.Persist, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := authorizeRoutedQuarantine(cfg, path); err == nil {
		t.Fatal("unreadable pause state authorized active enforcement")
	}
}

func TestQuarantineReconcilesFailuresRecoveriesAndAbsences(t *testing.T) {
	cfg := handoffGuardConfig()
	usb, wan := cfg.Uplinks[0], cfg.Uplinks[1]
	healthy := UplinkStatus{Present: true, Verified: true, GuardState: UplinkGuardVerified}
	failed := UplinkStatus{Present: true, GuardState: UplinkGuardUnprotected, Error: "invalid TCX"}
	unknown := routedUplinkPresence(wan, func(string) (int, error) { return 0, errors.New("netlink failure") })
	absent := routedUplinkPresence(usb, func(string) (int, error) { return 0, nil })
	if unknown.GuardState != UplinkGuardUnprotected || unknown.Error == "" || absent.GuardState != UplinkGuardAbsent {
		t.Fatalf("lookup failure confused with hot-unplug: %+v %+v", unknown, absent)
	}
	states := map[policy.Uplink]UplinkStatus{usb: failed, wan: healthy}
	common := RoutedCommonStatus{OK: true}
	check := func(target policy.Uplink, prepErr error, wantProtected bool, devices ...string) {
		t.Helper()
		verificationCount := make(map[policy.Uplink]int)
		applied := 0
		result, err := evaluateRoutedTarget(cfg, target, common, true, prepErr,
			func(u policy.Uplink) UplinkStatus {
				verificationCount[u]++
				return states[u]
			},
			func(got []string) error {
				applied++
				if !slices.Equal(got, devices) {
					t.Fatalf("quarantined %v, want %v", got, devices)
				}
				return nil
			})
		if err != nil || applied != 1 || verificationCount[target] != 1 ||
			result.Protected != wantProtected || result.Quarantined != slices.Contains(devices, target.Device) {
			t.Fatalf("result=%+v err=%v applied=%d checks=%v", result, err, applied, verificationCount)
		}
	}
	check(usb, nil, false, "eth2")
	states[wan] = failed
	check(wan, nil, false, "eth2", "eth0")
	states[usb] = healthy
	check(usb, nil, true, "eth0")
	check(usb, errors.New("prepare failed"), false, "eth2", "eth0")
	states[wan] = unknown
	check(usb, nil, true, "eth0")
	check(wan, nil, false, "eth0")
	states[wan], states[usb] = healthy, absent
	check(wan, nil, true)
	check(usb, nil, false)
	common = RoutedCommonStatus{Issues: []string{"shared nft mismatch"}}
	check(wan, nil, false, "eth2", "eth0")
	common.OK = true
	states[usb] = healthy
	check(usb, nil, true)
}

func TestQuarantineErrorPreventsSuccess(t *testing.T) {
	cfg := handoffGuardConfig()
	applyErr := errors.New("nft rejected transaction")
	for _, verified := range []bool{false, true} {
		res, err := evaluateRoutedTarget(cfg, cfg.Uplinks[0], RoutedCommonStatus{OK: true}, true, nil,
			func(policy.Uplink) UplinkStatus { return UplinkStatus{Present: true, Verified: verified} },
			func([]string) error { return applyErr })
		if !errors.Is(err, applyErr) || res.Protected || res.Quarantined || !strings.Contains(res.Reason, applyErr.Error()) {
			t.Fatalf("unverified mutation reported as success: %+v %v", res, err)
		}
	}
}

func TestQuarantineIdempotenceAndLiveDrift(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "fingerprint")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("TEST_NFT", dir)
	const nft = `#!/bin/sh
set -eu
cd "$TEST_NFT"
case "$*" in
  '-j list tables')
    if [ -f table ]; then
      echo '{"nftables":[{"table":{"family":"inet","name":"clatch_routed_quarantine"}}]}'
    else echo '{"nftables":[]}'; fi ;;
  'delete table inet clatch_routed_quarantine')
    [ -f table ] && [ ! -f refuse ] || exit 1
    mv table cleared
    echo delete >>actions ;;
  '-f -')
    cat >table
    echo apply >>actions ;;
  '-s -j list table inet clatch_routed_quarantine')
    [ -f table ]
    echo '{"nftables":[{"table":{"name":"clatch_routed_quarantine"}},{"chain":{"name":"forward"}}]}' ;;
  *) echo "unexpected nft invocation" >&2; exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(nft), 0700); err != nil {
		t.Fatal(err)
	}
	sync := func(devices ...string) {
		t.Helper()
		if err := syncQuarantineTable(devices, fp); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	sync("eth0", "eth2")
	sync("eth2", "eth0", "eth2")
	if err := os.Rename(filepath.Join(dir, "table"), filepath.Join(dir, "external-removal")); err != nil {
		t.Fatal(err)
	}
	sync("eth2", "eth0")
	refuse := filepath.Join(dir, "refuse")
	if err := os.WriteFile(refuse, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := syncQuarantineTable(nil, fp); err == nil {
		t.Fatal("failed delete was ignored")
	}
	if err := os.Remove(refuse); err != nil {
		t.Fatal(err)
	}
	sync()
	sync()
	got, err := os.ReadFile(filepath.Join(dir, "actions"))
	if err != nil || string(got) != "apply\napply\ndelete\n" {
		t.Fatalf("unexpected table updates %q: %v", got, err)
	}
}
