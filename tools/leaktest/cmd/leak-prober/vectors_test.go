package main

import (
	"errors"
	"syscall"
	"testing"
	"time"
)

func TestPhaseTrackerWakeAndRouteChange(t *testing.T) {
	pt := NewPhaseTracker("steady", 5*time.Second)
	base := time.Now()

	phase, bursting := pt.Current(base)
	if phase != "steady" || bursting {
		t.Fatalf("expected initial steady/false, got %s/%v", phase, bursting)
	}

	// Simulate a 10s sleep jump.
	woke, jump := pt.ObserveTick(base.Add(10*time.Second), 200*time.Millisecond)
	if !woke || jump < 9*time.Second {
		t.Fatalf("expected wake detection, got woke=%v jump=%s", woke, jump)
	}
	phase, bursting = pt.Current(base.Add(11 * time.Second))
	if phase != "post_wake" || !bursting {
		t.Fatalf("expected post_wake/true, got %s/%v", phase, bursting)
	}

	// After burst duration expires, return to steady.
	phase, bursting = pt.Current(base.Add(20 * time.Second))
	if phase != "steady" || bursting {
		t.Fatalf("expected steady/false after burst expires, got %s/%v", phase, bursting)
	}

	// Route change from utun1024 -> en0 triggers route_change burst.
	if pt.ObserveRoute(base.Add(21*time.Second), "utun1024") {
		t.Fatalf("first route observation should not trigger change")
	}
	if !pt.ObserveRoute(base.Add(22*time.Second), "en0") {
		t.Fatalf("expected route transition utun1024 -> en0 to trigger burst")
	}
	phase, bursting = pt.Current(base.Add(23 * time.Second))
	if phase != "route_change" || !bursting {
		t.Fatalf("expected route_change/true, got %s/%v", phase, bursting)
	}
}

func TestHelpers(t *testing.T) {
	if got := parseAckSrcIP("CLATCH-CATCHER-ACK observed_src_ip=203.0.113.10 port=39101\n"); got != "203.0.113.10" {
		t.Fatalf("unexpected parseAckSrcIP: %q", got)
	}
	if got := classifyNetErr(syscall.EPERM); got != "blocked" {
		t.Fatalf("expected EPERM -> blocked, got %q", got)
	}
	if got := classifyNetErr(errors.New("i/o timeout")); got != "timeout" {
		t.Fatalf("expected timeout, got %q", got)
	}
}
