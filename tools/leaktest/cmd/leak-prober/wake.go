package main

import (
	"sync"
	"time"
)

// PhaseTracker detects host sleep/wake events (via wall-clock jump relative to a
// monotonic tick) and outbound route transitions (e.g. utun1024 -> en0) so the
// prober automatically enters a high-frequency burst window right when firewall
// race conditions are most likely to happen.
type PhaseTracker struct {
	mu            sync.Mutex
	basePhase     string
	burstUntil    time.Time
	burstReason   string
	wakeAt        time.Time
	lastWall      time.Time
	lastRoute     string
	burstDuration time.Duration
	wakeThreshold time.Duration
}

func NewPhaseTracker(basePhase string, burstDuration time.Duration) *PhaseTracker {
	if basePhase == "" {
		basePhase = "steady"
	}
	if burstDuration <= 0 {
		burstDuration = 30 * time.Second
	}
	return &PhaseTracker{
		basePhase:     basePhase,
		lastWall:      time.Now().Round(0),
		burstDuration: burstDuration,
		wakeThreshold: 2 * time.Second,
	}
}

// ObserveTick compares the elapsed wall clock against the expected tick interval.
// A large forward jump indicates the system slept and just woke up.
func (p *PhaseTracker) ObserveTick(now time.Time, expectedInterval time.Duration) (woke bool, jump time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()

	wallNow := now.Round(0)
	elapsed := wallNow.Sub(p.lastWall)
	p.lastWall = wallNow

	threshold := expectedInterval + p.wakeThreshold
	if elapsed > threshold {
		p.wakeAt = now
		p.burstUntil = now.Add(p.burstDuration)
		p.burstReason = "post_wake"
		return true, elapsed
	}
	return false, 0
}

// ObserveRoute triggers a burst window whenever the active route interface changes
// (for example, when TUN drops and traffic falls back to en0, or vice versa).
func (p *PhaseTracker) ObserveRoute(now time.Time, routeIface string) bool {
	if routeIface == "" || routeIface == "unknown" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.lastRoute == "" {
		p.lastRoute = routeIface
		return false
	}
	if p.lastRoute != routeIface {
		p.lastRoute = routeIface
		p.burstUntil = now.Add(p.burstDuration)
		p.burstReason = "route_change"
		return true
	}
	return false
}

// Current returns the active phase label and whether burst cadence is currently engaged.
func (p *PhaseTracker) Current(now time.Time) (phase string, bursting bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.burstUntil.IsZero() && now.Before(p.burstUntil) {
		return p.burstReason, true
	}
	return p.basePhase, false
}
