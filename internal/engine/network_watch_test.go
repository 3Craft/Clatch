package engine

import (
	"bytes"
	"context"
	"testing"
	"time"

	"clatch-gateway/internal/policy"
)

type networkWatchStub struct {
	*stubDriver
	events        chan struct{}
	checks        chan bool
	subscriptions int
}

func (d *networkWatchStub) NetworkChanges(context.Context) <-chan struct{} {
	d.subscriptions++
	return d.events
}

func (d *networkWatchStub) ReconcileOnce(ctx context.Context, cfg policy.LoadedConfig, opts WatchOptions, full bool) WatchEvent {
	select {
	case d.checks <- full:
	case <-ctx.Done():
	}
	return d.stubDriver.ReconcileOnce(ctx, cfg, opts, full)
}

func TestNetworkWakeVerifiesFullTableAndKeepsPolling(t *testing.T) {
	cfg := watchConfig(t)
	d := &networkWatchStub{
		stubDriver: &stubDriver{mode: policy.ModeMacOS, guardMode: "pf-single-layer"},
		events:     make(chan struct{}, 8),
		checks:     make(chan bool, 4),
	}
	reg := NewRegistry()
	reg.Register(d)
	eng := New(reg)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := eng.Watch(ctx, WatchOptions{ConfigPath: cfg, Once: true}, true, nil); err != nil || d.subscriptions != 0 || len(d.checks) != 1 || !<-d.checks {
		t.Fatal("one-shot checks must not subscribe", err)
	}
	done := make(chan error, 1)
	go func() { done <- eng.Watch(ctx, WatchOptions{ConfigPath: cfg, Interval: 1}, true, nil) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	expect := func(full bool) {
		t.Helper()
		select {
		case got := <-d.checks:
			if got != full {
				t.Fatalf("full verification = %v, want %v", got, full)
			}
		case <-ctx.Done():
			t.Fatal("missing watch pass")
		}
	}
	expect(true)
	for range cap(d.events) {
		d.events <- struct{}{}
	}
	close(d.events)
	expect(true)  // A burst produces one extra full check, even if the source then closes.
	expect(false) // The scheduled lightweight check is still active.
	if d.subscriptions != 1 {
		t.Fatal("unexpected subscription count", d.subscriptions)
	}
}

type pauseNotice chan struct{}

func (notice pauseNotice) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"action":"paused"`)) {
		notice <- struct{}{}
	}
	return len(p), nil
}

func TestNetworkWakeRespectsPause(t *testing.T) {
	cfg := watchConfig(t)
	d := &networkWatchStub{
		stubDriver: &stubDriver{mode: policy.ModeMacOS, guardMode: "pf-single-layer"},
		events:     make(chan struct{}, 1),
		checks:     make(chan bool, 1),
	}
	reg := NewRegistry()
	reg.Register(d)
	eng := New(reg)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	paused := make(pauseNotice, 1)
	done := make(chan error, 1)
	go func() { done <- eng.Watch(ctx, WatchOptions{ConfigPath: cfg, Interval: 60, JSON: true}, true, paused) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-d.checks:
	case <-ctx.Done():
		t.Fatal("initial check missing")
	}
	if result, err := eng.Pause(ctx, PauseOptions{ConfigPath: cfg, Reason: "test"}, true); err != nil || !result.Paused {
		t.Fatal(result, err)
	}
	d.events <- struct{}{}
	select {
	case <-d.checks:
		t.Fatal("a network change triggered repair during an active pause")
	case <-paused:
	case <-ctx.Done():
		t.Fatal("no pause event on network change")
	}
}
