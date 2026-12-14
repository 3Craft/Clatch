package engine

import (
	"clatch-gateway/internal/policy"
	"context"
	"testing"
	"time"
)

func TestRecoveryNodeRefresh(t *testing.T) {
	initial := policy.NodeBindings{"node.example.org": {"1.1.1.1"}}
	rotated := policy.NodeBindings{"node.example.org": {"8.8.8.8"}}
	ready := make(chan struct{}, 3)
	n := nodeRefresh{resolve: func(ctx context.Context, b policy.NodeBindings) policy.NodeBindings {
		ready <- struct{}{}
		return rotated
	}}
	now := time.Unix(500, 0)
	if n.poll(t.Context(), now, initial) != nil {
		t.Fatal("wrote before resolution")
	}
	wait := func() {
		t.Helper()
		select {
		case <-ready:
		case <-time.After(time.Second):
			t.Fatal("resolver did not start")
		}
		select {
		case result := <-n.pending:
			n.pending <- result
		case <-time.After(time.Second):
			t.Fatal("no mock answer")
		}
	}
	wait()
	n.reset() // pause or a changed approval file
	if n.poll(t.Context(), now, initial) != nil {
		t.Fatal("old response survived reset")
	}
	wait()
	if got := n.poll(t.Context(), now.Add(time.Second), initial); !got.Equal(rotated) {
		t.Fatal(got)
	}
	if n.poll(t.Context(), now.Add(5*time.Second), rotated) != nil || n.pending != nil {
		t.Fatal("polled too frequently")
	}
	n.poll(t.Context(), now.Add(31*time.Second), rotated)
	wait()
	if got := n.poll(t.Context(), now.Add(32*time.Second), rotated); got != nil {
		t.Fatal("redundant reload")
	}
}
