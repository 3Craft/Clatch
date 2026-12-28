package client

import (
	"context"
	"testing"
	"time"
)

type simulatedRecovery struct {
	Mac
	report RecoveryReport
}

func (h *simulatedRecovery) ValidNodeDomain(name string) bool { return name == h.report.Host }

func (h *simulatedRecovery) InspectNode(_ context.Context, host string, discover bool) (RecoveryReport, Status, Whitelist) {
	r := h.report
	if discover {
		if host != "" {
			panic("unexpected hostname during discovery")
		}
		r.Host, r.Results = "", nil
	}
	return r, Status{State: "healthy", WatchService: "loaded"}, Whitelist{Networks: []string{"9.9.9.9/32"}}
}
func (h *simulatedRecovery) SetFollow(context.Context, string, bool) (Whitelist, error) {
	panic("unexpected write")
}
func (h *simulatedRecovery) RepairRules(context.Context) (Status, error) { panic("unexpected repair") }

func TestRecoveryNoImplicitWrites(t *testing.T) {
	h := &simulatedRecovery{report: RecoveryReport{Host: "node.example.org", Network: true, ReaderOK: true, RulesOK: true, Nodes: []string{"node.example.org"}, Results: []NodeCheck{{"8.8.8.8", "deny_egress"}}}}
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
	c.ConfigureRecovery(RecoveryOptions{Node: h.report.Host})
	c.DiagnoseNode("", true)
	next()
	if r := c.state.Recovery; r == nil || r.Host != "" || len(r.Results) != 0 || len(r.Nodes) != 1 {
		t.Fatal(r)
	}
	// Non-discovery checks should preserve previously discovered nodes.
	h.report.Nodes = nil
	c.DiagnoseNode(h.report.Host, false)
	next()
	if r := c.state.Recovery; r == nil || r.Issue() != "denied" || len(r.Nodes) != 1 {
		t.Fatal("lost discovered nodes:", r)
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
	c.DiagnoseNode(h.report.Host, false)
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

func TestLookupScope(t *testing.T) {
	const host = "node.example.org"
	r := RecoveryReport{Host: host, Network: true, ReaderOK: true, RulesOK: true,
		Results:  []NodeCheck{{"8.8.8.8", "allow_direct"}},
		Followed: map[string][]string{"other.example.org": nil}, WatchStopped: true}
	if issue := r.Issue(); issue != "allowed" {
		t.Fatal("another domain obscured lookup", issue)
	}
	r.Results = append(r.Results, NodeCheck{"1.1.1.1", "deny_egress"})
	s := State{Mac: true, Recovery: &r}
	for _, ip := range []string{"8.8.8.8/32", "9.9.9.9/32", "1.1.1.0/24"} {
		if _, ok := s.recoveryTarget(Confirmation{Action: Add, CIDR: ip}); ok {
			t.Fatal("unrelated edit would repeat DNS lookup", ip)
		}
	}
	if target, ok := s.recoveryTarget(Confirmation{Action: Add, CIDR: "1.1.1.1/32"}); !ok || target != host {
		t.Fatal(target, ok)
	}
}

func TestRecoveryIssues(t *testing.T) {
	report := RecoveryReport{ReaderOK: true, Network: true, RulesOK: true, Results: []NodeCheck{{"8.8.8.8", "allow_direct"}}, Followed: map[string][]string{"node.example.org": {"8.8.8.8"}}}
	if got := report.Issue(); got != "allowed" {
		t.Fatal(got)
	}
	report.WatchStopped = true
	if got := report.Issue(); got != "watch" {
		t.Fatal(got)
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
