package handoff

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
)

type fakeSnapshotter struct {
	mu   sync.Mutex
	snap Snapshot
	err  error
}

func (f *fakeSnapshotter) set(s Snapshot) {
	f.mu.Lock()
	f.snap = s
	f.mu.Unlock()
}

func (f *fakeSnapshotter) Snapshot(_ context.Context, origin string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Snapshot{}, f.err
	}
	s := f.snap
	if s.Origin == "" {
		s.Origin = origin
	}
	return s, nil
}

type fakeGuard struct {
	mu              sync.Mutex
	res             GuardCheckResult
	err             error
	enforceObserved []bool
}

func (g *fakeGuard) VerifyTarget(_ context.Context, _, _ string, enforceQuarantine bool) (GuardCheckResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.enforceObserved = append(g.enforceObserved, enforceQuarantine)
	if g.err != nil {
		return GuardCheckResult{}, g.err
	}
	res := g.res
	if !res.Protected && enforceQuarantine && res.Present {
		res.Quarantined = true
	}
	return res, nil
}

type fakeCleaner struct {
	mu    sync.Mutex
	calls []CleanupRequest
	res   CleanupResult
}

func (c *fakeCleaner) InspectAndClean(_ context.Context, req CleanupRequest) CleanupResult {
	c.mu.Lock()
	c.calls = append(c.calls, req)
	c.mu.Unlock()
	return c.res
}

type fakeMihomo struct {
	mu         sync.Mutex
	ver        proxy.MihomoVersion
	conns      proxy.MihomoConnectionsSnapshot
	closedIDs  [][]string
	closeRep   proxy.MihomoCloseReport
	connsErr   error
	versionErr error
}

func (m *fakeMihomo) Version(_ context.Context) (proxy.MihomoVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ver, m.versionErr
}

func (m *fakeMihomo) Connections(_ context.Context) (proxy.MihomoConnectionsSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conns, m.connsErr
}

func (m *fakeMihomo) CloseAndVerify(_ context.Context, ids []string) proxy.MihomoCloseReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := append([]string(nil), ids...)
	m.closedIDs = append(m.closedIDs, cp)
	return m.closeRep
}

type memSink struct {
	mu     sync.Mutex
	events []Event
}

func (s *memSink) Emit(ev Event) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return nil
}

func (s *memSink) list() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...)
}

func testRoutedConfig(t *testing.T, h *policy.UplinkHandoffConfig) policy.RoutedConfig {
	t.Helper()
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.10/32","192.168.0.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := policy.RoutedConfig{
		Schema:     1,
		LANDevices: []string{"br-lan"},
		LAN:        []string{"192.168.100.0/24"},
		Uplinks: []policy.Uplink{
			{Network: "wan", Device: "eth0"},
			{Network: "USB", Device: "eth2"},
		},
		Policy:  polPath,
		Handoff: h,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
}

func snapUSB() Snapshot {
	return Snapshot{
		ObservedAt:    time.Now(),
		DefaultDevice: "eth2",
		ProxyDevice:   "eth2",
		Uplinks: map[string]UplinkState{
			"eth2": {Network: "USB", Device: "eth2", Present: true, Up: true, Carrier: true, Ifindex: 7, IPv4: netip.MustParseAddr("192.168.11.2")},
			"eth0": {Network: "wan", Device: "eth0", Present: true, Up: true, Carrier: true, Ifindex: 2, IPv4: netip.MustParseAddr("192.168.6.20")},
		},
		KernelDrops: map[string]uint64{"wan/eth0": 5, "USB/eth2": 3},
	}
}

func snapWANAfterUSBUnplug() Snapshot {
	return Snapshot{
		ObservedAt:    time.Now(),
		DefaultDevice: "eth0",
		ProxyDevice:   "eth0",
		Uplinks: map[string]UplinkState{
			"eth2": {Network: "USB", Device: "eth2", Present: false},
			"eth0": {Network: "wan", Device: "eth0", Present: true, Up: true, Carrier: true, Ifindex: 2, IPv4: netip.MustParseAddr("192.168.6.20")},
		},
		KernelDrops: map[string]uint64{"wan/eth0": 8},
	}
}

func TestCoordinatorObserveModeZeroSideEffects(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		Mode:              policy.HandoffModeObserve,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
		ProtectedPrefixes: []string{"192.168.0.0/24"},
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: 2}}
	cl := &fakeCleaner{res: CleanupResult{SocketCandidates: 4, ConntrackCandidates: 2}}
	mh := &fakeMihomo{
		conns: proxy.MihomoConnectionsSnapshot{
			Connections: []proxy.MihomoConnection{{ID: "c1", Metadata: proxy.MihomoConnectionMetadata{DestinationIP: "1.1.1.1"}}},
		},
	}
	sink := &memSink{}

	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Cleaner: cl, Mihomo: mh, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.EstablishBaseline(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Identical snapshot must not emit an event.
	if ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginPollDetect}); ev != nil {
		t.Fatalf("unexpected event on steady state: %+v", ev)
	}

	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkLinkDown, Reason: "link_down"})
	if ev == nil {
		t.Fatal("expected observe event on failover")
	}
	if ev.Action != "observe_only" || ev.Direction != DirectionFailover || ev.EffectiveMode != policy.HandoffModeObserve {
		t.Fatalf("unexpected observe event: %+v", ev)
	}
	if ev.ClosedCount != 0 || ev.CandidateCount != 4 || ev.ConntrackMatches != 2 || ev.RemainingCount != 4 {
		t.Fatalf("observe mode must not close connections, got closed=%d candidates=%d", ev.ClosedCount, ev.CandidateCount)
	}
	if len(cl.calls) != 1 || !cl.calls[0].DryRun {
		t.Fatalf("observe mode must call cleaner strictly with DryRun=true: %+v", cl.calls)
	}
	if len(mh.closedIDs) != 0 {
		t.Fatalf("observe mode must never delete Mihomo connections")
	}
	if len(gd.enforceObserved) != 1 || gd.enforceObserved[0] {
		t.Fatalf("observe mode must never enforce firewall mutations")
	}
}

func TestCoordinatorUnconfirmedHandoverStaysReadOnly(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: false,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: 2}}
	cl := &fakeCleaner{res: CleanupResult{SocketCandidates: 2}}
	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Cleaner: cl})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = coord.EstablishBaseline(context.Background())

	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkLinkDown})
	if ev == nil || ev.Action != "skipped_handover_unconfirmed" || ev.EffectiveMode != policy.HandoffModeObserve || ev.Confidence != ConfidenceDegraded {
		t.Fatalf("expected safe downgrade when handover_confirmed=false, got %+v", ev)
	}
	if len(cl.calls) != 1 || !cl.calls[0].DryRun {
		t.Fatalf("unconfirmed handover must not perform active cleanup: %+v", cl.calls)
	}
}

func TestCoordinatorQuarantinesUnprotectedTarget(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: true,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: false, Present: true, Ifindex: 2, Reason: "TCX link missing on eth0"}}
	cl := &fakeCleaner{}
	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Cleaner: cl})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = coord.EstablishBaseline(context.Background())

	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkLinkDown})
	if ev == nil || ev.GuardStatus != GuardStatusQuarantined || ev.Action != "quarantine_unprotected" || ev.Confidence != ConfidenceDegraded {
		t.Fatalf("expected unprotected target to be quarantined, got %+v", ev)
	}
	if len(cl.calls) != 0 {
		t.Fatalf("must not clean connections when target guard is missing")
	}
}

func TestCoordinatorActiveFailoverDegradesHonestWhenMihomoLacksEvidence(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: true,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
		ProtectedPrefixes: []string{"192.168.0.0/24"},
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: 2}}
	cl := &fakeCleaner{res: CleanupResult{
		SocketCandidates: 3, SocketsClosed: 3, SocketsRemaining: 0,
		ConntrackCandidates: 3, ConntrackClosed: 3, ConntrackRemaining: 0,
	}}
	mh := &fakeMihomo{
		conns: proxy.MihomoConnectionsSnapshot{
			Connections: []proxy.MihomoConnection{
				{ID: "c-no-egress-field", Metadata: proxy.MihomoConnectionMetadata{DestinationIP: "1.1.1.1"}},
				{ID: "c-intranet", Metadata: proxy.MihomoConnectionMetadata{DestinationIP: "192.168.0.12"}},
			},
		},
	}

	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Cleaner: cl, Mihomo: mh})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = coord.EstablishBaseline(context.Background())

	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkLinkDown})
	if ev == nil {
		t.Fatal("expected failover event")
	}
	if ev.ClosedCount != 0 || ev.SocketClosedCount != 0 || ev.ConntrackClosedCount != 0 || ev.MihomoClosedCount != 0 || len(cl.calls) != 1 || !cl.calls[0].DryRun {
		t.Fatalf("unexpected cleanup counts: %+v", ev)
	}
	if len(mh.closedIDs) != 0 {
		t.Fatalf("must not delete unattributable Mihomo connections: %v", mh.closedIDs)
	}
	if ev.SkipReason != "mihomo_attribution_unavailable" || ev.Confidence != ConfidenceDegraded || ev.RemainingCount != 3 {
		t.Fatalf("expected honest degradation when Mihomo lacks egress evidence, got %+v", ev)
	}
	if ev.KernelGuardDropsDelta != 3 || ev.ExternalLeakVerification != "unverified" {
		t.Fatalf("expected distinct kernel drops delta=3 and external_leak_verification=unverified, got %+v", ev)
	}
}

func TestCoordinatorActiveFailoverWithMihomoAttributionEvidence(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: true,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
		ProtectedPrefixes: []string{"192.168.0.0/24"},
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: 2}}
	cl := &fakeCleaner{res: CleanupResult{SocketCandidates: 2, SocketsClosed: 2}}
	mh := &fakeMihomo{
		conns: proxy.MihomoConnectionsSnapshot{
			Connections: []proxy.MihomoConnection{
				{ID: "old-usb", Metadata: proxy.MihomoConnectionMetadata{DestinationIP: "1.1.1.1", OutboundInterface: "eth2"}},
				{ID: "new-wan", Metadata: proxy.MihomoConnectionMetadata{DestinationIP: "8.8.8.8", OutboundInterface: "eth0"}},
				{ID: "protected", Metadata: proxy.MihomoConnectionMetadata{DestinationIP: "192.168.0.12", OutboundInterface: "eth2"}},
			},
		},
		closeRep: proxy.MihomoCloseReport{Requested: 1, Closed: 1, Verified: true, Remaining: 0},
	}

	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Cleaner: cl, Mihomo: mh})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = coord.EstablishBaseline(context.Background())

	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkLinkDown})
	if ev == nil || ev.Action != "failover_preview" || ev.MihomoHints != 1 || ev.MihomoClosedCount != 0 || ev.Confidence != ConfidenceEstimated {
		t.Fatalf("expected one unverified Mihomo hint without mutation, got %+v", ev)
	}
	if len(mh.closedIDs) != 0 || len(cl.calls) != 1 || !cl.calls[0].DryRun || len(cl.calls[0].OnlyDestinations) != 1 {
		t.Fatalf("active mode must only preview scoped old-uplink sockets, got %v %v", mh.closedIDs, cl.calls)
	}
}

func TestCoordinatorFailbackDrainAndCancelOnFlap(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: true,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
		ProtectedPrefixes: []string{"192.168.0.0/24"},
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		FailbackDrainSec:  1,
	})
	sn := &fakeSnapshotter{snap: snapWANAfterUSBUnplug()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: 9}}
	cl := &fakeCleaner{res: CleanupResult{SocketCandidates: 1, SocketsClosed: 1}}
	sink := &memSink{}

	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Cleaner: cl, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = coord.EstablishBaseline(context.Background())

	// Failback to USB (new ifindex 9).
	sUSB9 := snapUSB()
	sUSB9.Uplinks["eth2"] = UplinkState{Network: "USB", Device: "eth2", Present: true, Up: true, Carrier: true, Ifindex: 9, IPv4: netip.MustParseAddr("192.168.11.5")}
	sn.set(sUSB9)

	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkRoute, Reason: "usb_recovered"})
	if ev == nil || ev.Direction != DirectionFailback || ev.Action != "failback_drain_scheduled" {
		t.Fatalf("expected failback_drain_scheduled, got %+v", ev)
	}

	// Steady-state periodic reconcile notifications while waiting for drain MUST NOT cancel the drain timer.
	coord.Notify(context.Background(), TransitionTrigger{Origin: OriginPollDetect, Reason: "periodic_reconcile"})
	time.Sleep(350 * time.Millisecond)

	// Wait for the 1s drain timer to fire and verify OnlyDestinations was enforced.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(sink.list()) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	events := sink.list()
	if len(events) < 2 {
		t.Fatalf("expected failback drain cleanup event, got %d events", len(events))
	}
	drainEv := events[1]
	if drainEv.Action != "failback_drain_preview" || drainEv.DrainMS == nil || *drainEv.DrainMS < 900 || drainEv.ClosedCount != 0 {
		t.Fatalf("unexpected drain event: %+v", drainEv)
	}
	if len(cl.calls) != 1 || !cl.calls[0].DryRun || len(cl.calls[0].OnlyDestinations) != 1 || cl.calls[0].OldSourceIP != netip.MustParseAddr("192.168.6.20") {
		t.Fatalf("failback drain must strictly scope cleanup to backup IP and proxy endpoints: %+v", cl.calls)
	}
}

func TestCoordinatorReenumerationVerifiesNewIfindex(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: true,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: false, Present: true, Ifindex: 12, Reason: "ifindex mismatch"}}
	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = coord.EstablishBaseline(context.Background())

	reenum := snapUSB()
	reenum.Uplinks["eth2"] = UplinkState{Network: "USB", Device: "eth2", Present: true, Up: true, Carrier: true, Ifindex: 12, IPv4: netip.MustParseAddr("192.168.11.9")}
	sn.set(reenum)

	ev := coord.ProcessNow(context.Background(), 0, TransitionTrigger{Origin: OriginNetlinkRoute})
	if ev == nil || ev.TriggerReason != "ifindex_reenumerated" || ev.OldUplink.Ifindex != 7 || ev.NewUplink.Ifindex != 12 || ev.GuardStatus != GuardStatusQuarantined {
		t.Fatalf("expected reenumeration guard check & quarantine, got %+v", ev)
	}
}

func TestReadinessProbeForbidsDirectAllowedTargetAndMeasuresRecovery(t *testing.T) {
	// 1. Target inside direct whitelist must be rejected.
	cfgDirect := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode: policy.HandoffModeObserve,
		ReadinessProbe: &policy.HandoffProbeConfig{
			ProxyURL:  "http://127.0.0.1:7893",
			TargetURL: "http://198.51.100.10/",
		},
	})
	resDirect := (DefaultProber{}).Probe(context.Background(), cfgDirect, time.Now())
	if resDirect.Attempted || resDirect.DirectForbidden || resDirect.Confidence != ConfidenceDegraded {
		t.Fatalf("probe must refuse direct-allowed target, got %+v", resDirect)
	}

	// 2. Target outside direct whitelist succeeds on retry through local proxy.
	var hits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer proxySrv.Close()

	cfgProxy := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode: policy.HandoffModeActive,
		ReadinessProbe: &policy.HandoffProbeConfig{
			ProxyURL:        proxySrv.URL,
			TargetURL:       "http://203.0.113.55/ping",
			TargetIP:        "203.0.113.55",
			TimeoutMS:       1000,
			MaxWindowMS:     3000,
			RetryIntervalMS: 50,
		},
	})
	res := (DefaultProber{}).Probe(context.Background(), cfgProxy, time.Now())
	if !res.Attempted || !res.Succeeded || !res.DirectForbidden || res.Attempts != 2 || res.ProxyReadyMS == nil || res.Confidence != ConfidenceConfirmed {
		t.Fatalf("expected confirmed retry recovery through proxy, got %+v", res)
	}
}

func TestParseAndFilterSocketsAndConntrack(t *testing.T) {
	ssOut := `
ESTAB 0 0 192.168.11.2:41000 198.51.100.10:443 users:(("clash",pid=8204,fd=25))
ESTAB 0 0 192.168.11.2:41001 192.168.0.12:443 users:(("clash",pid=8204,fd=26))
ESTAB 0 0 192.168.11.2:41002 198.51.100.10:22 users:(("dropbear",pid=500,fd=5))
ESTAB 0 0 192.168.6.20:52000 198.51.100.10:443 users:(("mihomo",pid=8204,fd=27))
SYN-SENT 0 1 192.168.11.2%eth2:41003 198.51.100.11:443 users:(("mihomo",pid=8204,fd=28))
`
	sockets := ParseSSSockets(ssOut, "tcp")
	filtered := FilterSockets(sockets, CleanupRequest{
		OldSourceIP:       netip.MustParseAddr("192.168.11.2"),
		ProxyProcesses:    []string{"mihomo", "clash"},
		ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
	})
	if len(filtered) != 2 || filtered[0].LocalPort != 41000 || filtered[1].LocalPort != 41003 {
		t.Fatalf("unexpected filtered sockets: %+v", filtered)
	}

	// Failback OnlyDestinations filter must further narrow to explicit ProxyEndpoints only.
	failbackOnly := FilterSockets(sockets, CleanupRequest{
		OldSourceIP:       netip.MustParseAddr("192.168.6.20"),
		ProxyProcesses:    []string{"mihomo", "clash"},
		ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
		OnlyDestinations:  []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
	})
	if len(failbackOnly) != 1 || failbackOnly[0].LocalPort != 52000 {
		t.Fatalf("unexpected failback filtered sockets: %+v", failbackOnly)
	}

	ctOut := `
tcp      6 431999 ESTABLISHED src=192.168.11.2 dst=198.51.100.10 sport=41000 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41000 [ASSURED]
tcp      6 431999 ESTABLISHED src=192.168.11.2 dst=192.168.0.12 sport=41001 dport=443 src=192.168.0.12 dst=192.168.11.2 sport=443 dport=41001 [ASSURED]
tcp      6 431999 ESTABLISHED src=192.168.6.20 dst=198.51.100.10 sport=52000 dport=443 src=198.51.100.10 dst=192.168.6.20 sport=443 dport=52000 [ASSURED]
`
	ctFiltered := FilterConntrack(ParseConntrackEntries(ctOut), CleanupRequest{
		OldSourceIP:       netip.MustParseAddr("192.168.11.2"),
		ProtectedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/24")},
	})
	if len(ctFiltered) != 1 || ctFiltered[0].OrigSPort != 41000 {
		t.Fatalf("unexpected filtered conntrack: %+v", ctFiltered)
	}

	routeJSON := `[{"dst":"default","gateway":"192.168.6.1","dev":"eth0","metric":20},{"dst":"default","gateway":"192.168.11.1","dev":"eth2","metric":10}]`
	dev, gw, _, ok := ParseDefaultRouteDevice([]byte(routeJSON))
	if !ok || dev != "eth2" || gw != netip.MustParseAddr("192.168.11.1") {
		t.Fatalf("ParseDefaultRouteDevice = (%q, %v, %t)", dev, gw, ok)
	}

	batches := BuildSSKillBatches(filtered, 24)
	if len(batches) != 1 || batches[0][0] != "-K" || batches[0][1] != "-t" || !strings.Contains(strings.Join(batches[0], " "), "src 192.168.11.2:41000 and dst 198.51.100.10:443 ) or ( src 192.168.11.2:41003 and dst 198.51.100.11:443") {
		t.Fatalf("unexpected ss kill batch: %v", batches)
	}
	ctArgs := BuildConntrackDeleteArgs(ctFiltered, netip.MustParseAddr("192.168.11.2"))
	if len(ctArgs) != 1 || strings.Join(ctArgs[0], " ") != "-D -p tcp -s 192.168.11.2 -d 198.51.100.10 --sport 41000 --dport 443" {
		t.Fatalf("unexpected conntrack delete args: %v", ctArgs)
	}
}

func TestNDJSONSinkRotationAndSanitization(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "handoff.ndjson")
	var buf bytes.Buffer
	sink := NewNDJSONSink(&buf, logFile, 250)

	ms := int64(42)
	ev := Event{
		Timestamp:                "2026-12-25T06:00:00Z",
		ClockDomain:              "monotonic",
		ObservationOrigin:        OriginNetlinkLinkDown,
		EventID:                  "hf-1",
		Direction:                DirectionFailover,
		TriggerReason:            "link_down",
		Mode:                     policy.HandoffModeActive,
		EffectiveMode:            policy.HandoffModeActive,
		OldUplink:                UplinkRef{Network: "USB", Device: "eth2", Ifindex: 7},
		NewUplink:                UplinkRef{Network: "wan", Device: "eth0", Ifindex: 2},
		GuardStatus:              GuardStatusVerified,
		Action:                   "targeted_cleanup",
		RouteSeenMS:              &ms,
		Confidence:               ConfidenceConfirmed,
		ExternalLeakVerification: "unverified",
	}
	if err := sink.Emit(ev); err != nil {
		t.Fatal(err)
	}
	if err := sink.Emit(ev); err != nil {
		t.Fatal(err)
	}

	// Windows exposes only the read-only flag, not POSIX permission bits.
	info, err := os.Stat(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}
	if _, err := os.Stat(logFile + ".1"); err != nil {
		t.Fatalf("expected rotated .1 file: %v", err)
	}
	// Verify valid JSON line emitted to stream.
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d", len(lines))
	}
	var decoded Event
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("invalid NDJSON output: %v", err)
	}
	if decoded.Schema != EventSchemaVersion || decoded.EventID != "hf-1" || decoded.ExternalLeakVerification != "unverified" {
		t.Fatalf("unexpected decoded event: %+v", decoded)
	}
}
