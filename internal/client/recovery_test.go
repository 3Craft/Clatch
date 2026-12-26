package client

import (
	"context"
	"testing"
	"time"
)

func TestRecoveryNetworkDebounce(t *testing.T) {
	r := recoverySession{opts: RecoveryOptions{}.Defaults()}
	now := time.Unix(200, 0)
	for _, tc := range []struct {
		seconds      int
		key          string
		run, changed bool
	}{
		{0, "wifi-A", true, false}, {1, "wifi-B", false, true}, {3, "wifi-C", false, true}, {5, "wifi-C", false, false}, {6, "wifi-C", true, false}, {65, "wifi-C", false, true}, {68, "wifi-C", true, false},
	} {
		due, changed := r.due(now.Add(time.Duration(tc.seconds)*time.Second), tc.key)
		if due != tc.run || changed != tc.changed {
			t.Fatalf("%+v got %v %v", tc, due, changed)
		}
	}
}

type simulatedRecovery struct {
	Mac
	report RecoveryReport
}

func (h *simulatedRecovery) NetworkKey(context.Context) string { return "wifi" }
func (h *simulatedRecovery) InspectNode(context.Context, RecoveryOptions, bool) (RecoveryReport, Status, Whitelist) {
	return h.report, Status{State: "healthy", WatchService: "loaded"}, Whitelist{Networks: []string{"9.9.9.9/32"}}
}
func (h *simulatedRecovery) SetFollow(context.Context, string, bool) (Whitelist, error) {
	panic("unexpected write")
}
func (h *simulatedRecovery) RepairRules(context.Context) (Status, error) { panic("unexpected repair") }

func TestRecoveryNoImplicitWrites(t *testing.T) {
	h := &simulatedRecovery{report: RecoveryReport{Host: "node.example.org", LocalProxy: true, ReaderOK: true, RulesOK: true, Results: []NodeCheck{{"8.8.8.8", "deny_egress"}}}}
	q := make(chan func(), 4)
	c := &Controller{unix: h, state: State{Mac: true}, dispatch: func(fn func()) { q <- fn }}
	defer c.Close()
	next := func() {
		t.Helper()
		select {
		case fn := <-q:
			fn()
		case <-time.After(time.Second):
			t.Fatal("callback missing")
		}
	}
	c.ConfigureRecovery(RecoveryOptions{Node: h.report.Host, Failures: 2})
	for i := 1; i <= 2; i++ {
		c.DiagnoseNode(false)
		next()
		if r := c.state.Recovery; r == nil || r.Issue() != "denied" || r.Alert != (i == 2) {
			t.Fatal(r)
		}
	}
	c.Request(FollowNode, "other.example.org")
	if c.state.Prompt != nil {
		t.Fatal("unreviewed domain was accepted")
	}
	c.Request(FollowNode, h.report.Host)
	if c.state.Prompt == nil || c.state.Prompt.Summary != h.report.Host {
		t.Fatal("confirmation missing")
	}
	c.Cancel()
	c.DiagnoseNode(false)
	c.ConfigureRecovery(RecoveryOptions{})
	next()
	if c.state.Recovery != nil || c.state.Inspecting {
		t.Fatal("stale inspection published")
	}
	c.state.Status.CanResume = true
	for _, a := range []Action{FollowNode, UnfollowNode, RepairRules, Add} {
		if c.state.Can(a) {
			t.Fatal("repair allowed while paused", a)
		}
	}
}

func TestRecoveryHistoryAndReason(t *testing.T) {
	last := &RecoveryReport{ReaderOK: true, Followed: map[string][]string{"node.example.org": {"1.1.1.1"}}}
	report := RecoveryReport{ReaderOK: true, Network: true, LocalProxy: true, RulesOK: true, UpstreamWaiting: true, Results: []NodeCheck{{"8.8.8.8", "allow_direct"}}, Followed: map[string][]string{"node.example.org": {"8.8.8.8"}}}
	report.updateHistory(last, RecoveryOptions{}.Defaults(), false, make([]RecoveryEvent, 10))
	if got := report.Issue(); got != "connecting" {
		t.Fatal(got)
	}
	if len(report.History) != 10 || !report.History[0].RulesRestored || !report.History[0].AddressesUpdated {
		t.Fatal(report.History)
	}
	report.Results[0].Decision = "deny_egress"
	if got := report.Issue(); got != "denied" {
		t.Fatal(got)
	}
	report.Paused = true
	if got := report.Issue(); got != "paused" {
		t.Fatal(got)
	}
}

type reconnectMac struct {
	Mac
	started chan context.Context
}

func (h *reconnectMac) WatchReconnect(ctx context.Context, report func(ReconnectReport)) {
	h.started <- ctx
	report(ReconnectReport{Closed: 1})
	<-ctx.Done()
}

func TestFastReconnectLifecycle(t *testing.T) {
	h := &reconnectMac{started: make(chan context.Context, 2)}
	q := make(chan func(), 2)
	c := &Controller{unix: h, state: State{Mac: true, Status: Status{State: "healthy"}}, dispatch: func(fn func()) { q <- fn }}
	defer c.Close()
	c.ConfigureRecovery(RecoveryOptions{})
	if c.cancelReconnect != nil {
		t.Fatal("reconnect enabled by default")
	}
	c.ConfigureRecovery(RecoveryOptions{FastReconnect: true})
	next := func() context.Context {
		select {
		case ctx := <-h.started:
			return ctx
		case <-time.After(time.Second):
			t.Fatal("monitor not started")
		}
		return nil
	}
	first := next()
	c.state.Busy = Pause
	c.publish()
	if first.Err() == nil {
		t.Fatal("pause did not cancel monitor")
	}
	select {
	case fn := <-q:
		fn()
	case <-time.After(time.Second):
		t.Fatal("missing callback")
	}
	if c.state.Reconnect.Closed != 0 {
		t.Fatal("stale report")
	}
	c.state.Busy = Idle
	c.publish()
	second := next()
	c.ConfigureRecovery(RecoveryOptions{})
	if second.Err() == nil {
		t.Fatal("setting did not cancel monitor")
	}
	c.ConfigureRecovery(RecoveryOptions{FastReconnect: true})
	third := next()
	c.Close()
	if third.Err() == nil {
		t.Fatal("quit did not cancel monitor")
	}
}
