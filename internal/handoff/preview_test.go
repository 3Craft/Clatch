package handoff

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"clatch-gateway/internal/policy"
)

type failingConfirmation struct{ n int }

func (f *failingConfirmation) Snapshot(context.Context, string) (Snapshot, error) {
	f.n++
	switch f.n {
	case 1:
		return snapUSB(), nil
	case 2:
		return snapWANAfterUSBUnplug(), nil
	}
	return Snapshot{}, errors.New("route lookup failed")
}

func TestFailedConfirmationAndChangedIndexAbort(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{Mode: "active", HandoverConfirmed: true, PrimaryNetwork: "USB", BackupNetwork: "wan", ProxyEndpoints: []string{"198.51.100.10/32"}})
	for _, index := range []int{2, 11} {
		sn := &fakeSnapshotter{snap: snapUSB()}
		var source Snapshotter = sn
		if index == 2 {
			source = &failingConfirmation{}
		}
		cl := &fakeCleaner{}
		coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: source, Guard: &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: index}}, Cleaner: cl})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := coord.EstablishBaseline(t.Context()); err != nil {
			t.Fatal(err)
		}
		sn.set(snapWANAfterUSBUnplug())
		ev := coord.ProcessNow(t.Context(), 0, TransitionTrigger{})
		if ev == nil || ev.Action != "aborted_superseded" || len(cl.calls) != 0 {
			t.Fatalf("stale transition %+v, calls %v", ev, cl.calls)
		}
	}
}

func TestObserveUnprotectedStillReportsCandidates(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{Mode: "observe", HandoverConfirmed: true, PrimaryNetwork: "USB", BackupNetwork: "wan", ProxyEndpoints: []string{"198.51.100.10/32", "198.51.100.11/32"}})
	sn := &fakeSnapshotter{snap: snapUSB()}
	guard := &fakeGuard{res: GuardCheckResult{Present: true, Ifindex: 2}}
	cl := &fakeCleaner{res: CleanupResult{SocketCandidates: 1}}
	deps := Dependencies{Snapshotter: sn, Guard: guard, Cleaner: cl, ModeOverride: "active"}
	if _, err := NewCoordinator(cfg, deps); err == nil {
		t.Fatal("unexpected elevation to active")
	}
	deps.ModeOverride = ""
	coord, err := NewCoordinator(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.EstablishBaseline(t.Context()); err != nil {
		t.Fatal(err)
	}
	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(t.Context(), 0, TransitionTrigger{})
	if ev == nil || ev.Confidence != ConfidenceDegraded || ev.CandidateCount != 1 || ev.ClosedCount != 0 || guard.enforceObserved[0] ||
		len(cl.calls) != 1 || !cl.calls[0].DryRun || len(cl.calls[0].OnlyDestinations) != 2 {
		t.Fatalf("observation failed %+v %#v", ev, cl.calls)
	}
}

func TestOnlyMatchingLocalSocketCanCorroborateConntrack(t *testing.T) {
	old := netip.MustParseAddr("192.168.11.2")
	ct := ParseConntrackEntries(`tcp 6 40 ESTABLISHED src=192.168.8.9 dst=198.51.100.10 sport=41000 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41000
tcp 6 40 ESTABLISHED src=192.168.11.2 dst=198.51.100.10 sport=41001 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41001
tcp 6 40 ESTABLISHED src=192.168.11.2 dst=198.51.100.10 sport=41000 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41000`)
	rows := FilterConntrack(ct, CleanupRequest{OldSourceIP: old})
	sockets := ParseSSSockets(`ESTAB 0 0 192.168.11.2:41000 198.51.100.10:443 users:(("clash",pid=8204,fd=25))`, "tcp")
	if len(rows) != 2 || SocketConntrackMatches(rows, sockets) != 1 || SocketConntrackMatches(rows, nil) != 0 {
		t.Fatalf("unrelated flows entered the preview %+v", rows)
	}
}

func TestProbeRejectsConflictingTargetsAndReloadedPolicy(t *testing.T) {
	cfg := testRoutedConfig(t, nil)
	for _, raw := range []string{"http://198.51.100.10", "http://example.com", "https://[::1]", "http://127.0.0.1"} {
		if _, err := resolveProbeTargetIP(policy.HandoffProbeConfig{TargetURL: raw, TargetIP: "203.0.113.2"}); err == nil {
			t.Errorf("accepted ambiguous target %s", raw)
		}
	}
	h := policy.HandoffProbeConfig{TargetURL: "https://example.com:8443/ok", TargetIP: "203.0.113.2"}
	if err := VerifyProbeTargetForbidden(cfg, h); err != nil {
		t.Fatal(err)
	}
	tr, err := buildProbeTransport("http://127.0.0.1:7893", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	target, host := pinnedProbeURL(h, tr)
	if target != "https://203.0.113.2:8443/ok" || host != "example.com:8443" || tr.TLSClientConfig.ServerName != "example.com" || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("HTTPS target must use the checked IP with the original TLS identity")
	}
	if err := os.WriteFile(cfg.Policy, []byte(`{"schema":1,"networks":["203.0.113.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProbeTargetForbidden(cfg, h); err == nil {
		t.Fatal("probe ignored a live policy update")
	}
	for _, raw := range []string{"transparent", "http://192.168.8.1:7893"} {
		if _, err := buildProbeTransport(raw, time.Second); err == nil {
			t.Fatalf("accepted unsafe proxy %q", raw)
		}
	}
}

func TestProbeRedirectIsNotReadiness(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://203.0.113.2/login", http.StatusFound)
	}))
	defer srv.Close()
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{Mode: "observe", ReadinessProbe: &policy.HandoffProbeConfig{ProxyURL: srv.URL, TargetURL: "http://203.0.113.1/", TimeoutMS: 300, MaxWindowMS: 500, RetryIntervalMS: 100}})
	res := (DefaultProber{}).Probe(t.Context(), cfg, time.Now())
	if res.Succeeded || res.ProxyReadyMS != nil || res.ProxyTCPMS != nil || res.LocalProxyTCPMS == nil || res.Confidence != ConfidenceTimeout {
		t.Fatalf("misleading readiness %+v", res)
	}
}
