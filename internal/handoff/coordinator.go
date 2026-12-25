package handoff

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
)

// Coordinator implements the routed-WAN uplink handoff state machine:
// baseline tracking, debounce & flapping suppression, pre-action guard/route verification,
// observe vs active enforcement, targeted old-uplink cleanup, Mihomo evidence-based attribution,
// bounded failback draining, and sanitized NDJSON event emission.
type Coordinator struct {
	cfg      policy.RoutedConfig
	hcfg     policy.UplinkHandoffConfig
	mode     string
	snap     Snapshotter
	guard    GuardChecker
	cleaner  Cleaner
	mihomo   MihomoController
	prober   Prober
	sink     EventSink
	nowFn    func() time.Time
	debounce time.Duration

	mu              sync.Mutex
	baselineReady   bool
	lastSnap        Snapshot
	lastActiveDev   string
	lastActiveNet   string
	lastKnownIPv4   map[string]netip.Addr
	lastKnownIndex  map[string]int
	debounceSeq     uint64
	transitionGen   uint64
	eventSeq        uint64
	debounceCancel  context.CancelFunc
	activeCancel    context.CancelFunc
	drainCancel     context.CancelFunc
	inFlightRunning atomic.Bool
}

// Dependencies bundles injectable runtime components for the Coordinator.
type Dependencies struct {
	Snapshotter  Snapshotter
	Guard        GuardChecker
	Cleaner      Cleaner
	Mihomo       MihomoController
	Prober       Prober
	Sink         EventSink
	Now          func() time.Time
	ModeOverride string
}

// NewCoordinator constructs a Coordinator for a validated RoutedConfig.
func NewCoordinator(cfg policy.RoutedConfig, deps Dependencies) (*Coordinator, error) {
	var hcfg policy.UplinkHandoffConfig
	if cfg.Handoff != nil {
		hcfg = *cfg.Handoff
	}
	mode := hcfg.EffectiveMode()
	if deps.ModeOverride != "" {
		switch deps.ModeOverride {
		case policy.HandoffModeObserve, policy.HandoffModeActive:
			mode = deps.ModeOverride
		default:
			return nil, fmt.Errorf("invalid handoff mode override %q", deps.ModeOverride)
		}
	}
	if deps.Snapshotter == nil {
		return nil, fmt.Errorf("handoff coordinator requires a snapshotter")
	}
	if deps.Guard == nil {
		return nil, fmt.Errorf("handoff coordinator requires a guard checker")
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Coordinator{
		cfg:            cfg,
		hcfg:           hcfg,
		mode:           mode,
		snap:           deps.Snapshotter,
		guard:          deps.Guard,
		cleaner:        deps.Cleaner,
		mihomo:         deps.Mihomo,
		prober:         deps.Prober,
		sink:           deps.Sink,
		nowFn:          nowFn,
		debounce:       time.Duration(hcfg.EffectiveDebounceMS()) * time.Millisecond,
		lastKnownIPv4:  make(map[string]netip.Addr),
		lastKnownIndex: make(map[string]int),
	}, nil
}

// EffectiveMode returns "active" only when mode is active AND handover_confirmed is true.
func (c *Coordinator) EffectiveMode() string {
	if c.mode == policy.HandoffModeActive && c.hcfg.HandoverConfirmed {
		return policy.HandoffModeActive
	}
	if c.mode == policy.HandoffModeActive || c.mode == policy.HandoffModeObserve {
		return policy.HandoffModeObserve
	}
	return policy.HandoffModeDisabled
}

// EstablishBaseline captures the initial uplink/route/address state without firing a switch action.
func (c *Coordinator) EstablishBaseline(ctx context.Context) (Snapshot, error) {
	snap, err := c.snap.Snapshot(ctx, OriginManualCheck)
	if err != nil {
		return Snapshot{}, err
	}
	c.mu.Lock()
	c.recordSnapshotLocked(snap)
	c.baselineReady = true
	c.mu.Unlock()
	return snap, nil
}

// InspectStatus produces a strictly read-only StatusReport (zero mutations).
func (c *Coordinator) InspectStatus(ctx context.Context, configPath string) (StatusReport, error) {
	snap, err := c.snap.Snapshot(ctx, OriginManualCheck)
	if err != nil {
		return StatusReport{}, err
	}
	activeDev := snap.ActiveUplinkDevice()
	activeNet := c.networkForDevice(activeDev)
	activeRef := UplinkRef{Network: activeNet, Device: activeDev}
	if st, ok := snap.Uplinks[activeDev]; ok {
		activeRef.Ifindex = st.Ifindex
	}

	rep := StatusReport{
		Config:            configPath,
		Mode:              c.mode,
		EffectiveMode:     c.EffectiveMode(),
		HandoverConfirmed: c.hcfg.HandoverConfirmed,
		ActiveUplink:      activeRef,
		DefaultDevice:     snap.DefaultDevice,
		ProxyDevice:       snap.ProxyDevice,
		Uplinks:           snap.Uplinks,
	}
	if c.mode == policy.HandoffModeActive && !c.hcfg.HandoverConfirmed {
		rep.Warnings = append(rep.Warnings, "mode is active but handover_confirmed=false; runtime stays in observe-only until legacy cleanup handover is confirmed")
	}
	if activeDev != "" {
		g, gErr := c.guard.VerifyTarget(ctx, activeNet, activeDev, false)
		if gErr != nil {
			rep.Issues = append(rep.Issues, "guard check failed: "+gErr.Error())
		} else {
			rep.Guard = g
			if !g.Protected {
				rep.Issues = append(rep.Issues, fmt.Sprintf("active uplink %s (%s) is not verified protected: %s", activeNet, activeDev, g.Reason))
			}
		}
	} else {
		rep.Warnings = append(rep.Warnings, "no active routed uplink detected")
	}

	if c.mihomo != nil {
		ms := MihomoStatusSummary{Configured: true}
		ver, err := c.mihomo.Version(ctx)
		if err != nil {
			ms.Error = err.Error()
			rep.Warnings = append(rep.Warnings, "mihomo controller unreachable or unauthorized: "+err.Error())
		} else {
			ms.Reachable = true
			ms.Version = ver.Version
			ms.Meta = ver.Meta
			if conns, cErr := c.mihomo.Connections(ctx); cErr != nil {
				ms.Error = cErr.Error()
				rep.Warnings = append(rep.Warnings, "mihomo /connections query failed: "+cErr.Error())
			} else {
				ms.ConnectionCount = len(conns.Connections)
				attr := proxy.AttributeMihomoConnections(conns.Connections, proxy.AttributionRequest{
					OldDevice:         activeDev,
					ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
				})
				ms.EvidenceAvailable = attr.EvidenceAvailable
				if !attr.EvidenceAvailable && len(conns.Connections) > 0 {
					ms.AttributionNote = "controller /connections does not expose outbound interface or source IP; API-level per-connection deletion will degrade safely to kernel-level old-source socket cleanup"
				}
			}
		}
		rep.Mihomo = ms
	}
	return rep, nil
}

// Notify signals that a link/address/route change occurred. Rapid duplicate events are coalesced
// over the debounce window without cancelling an already-running transition unless the uplink
// actually changes again.
func (c *Coordinator) Notify(ctx context.Context, trig TransitionTrigger) {
	if trig.ObservedAt.IsZero() {
		trig.ObservedAt = c.nowFn()
	}
	if trig.Origin == "" {
		trig.Origin = OriginPollDetect
	}

	c.mu.Lock()
	c.debounceSeq++
	seq := c.debounceSeq
	if c.debounceCancel != nil {
		c.debounceCancel()
	}
	debounceCtx, cancel := context.WithCancel(ctx)
	c.debounceCancel = cancel
	debounce := c.debounce
	c.mu.Unlock()

	if debounce <= 0 {
		go func() {
			defer cancel()
			_ = c.evaluateAfterDebounce(ctx, seq, trig)
		}()
		return
	}

	go func() {
		defer cancel()
		timer := time.NewTimer(debounce)
		defer timer.Stop()
		select {
		case <-debounceCtx.Done():
			return
		case <-timer.C:
			_ = c.evaluateAfterDebounce(ctx, seq, trig)
		}
	}()
}

func (c *Coordinator) evaluateAfterDebounce(parentCtx context.Context, seq uint64, trig TransitionTrigger) *Event {
	c.mu.Lock()
	stale := seq != c.debounceSeq
	c.mu.Unlock()
	if stale || parentCtx.Err() != nil {
		return nil
	}
	return c.ProcessNow(parentCtx, 0, trig)
}

// ProcessNow evaluates the current snapshot synchronously (gen=0 allocates a new transition
// generation only when an actual uplink switch or ifindex re-enumeration is detected).
func (c *Coordinator) ProcessNow(ctx context.Context, gen uint64, trig TransitionTrigger) *Event {
	if trig.ObservedAt.IsZero() {
		trig.ObservedAt = c.nowFn()
	}
	if trig.Origin == "" {
		trig.Origin = OriginManualCheck
	}

	snap, err := c.snap.Snapshot(ctx, trig.Origin)
	if err != nil {
		return nil
	}

	c.mu.Lock()
	if !c.baselineReady {
		c.recordSnapshotLocked(snap)
		c.baselineReady = true
		c.mu.Unlock()
		return nil
	}

	oldDev := c.lastActiveDev
	oldNet := c.lastActiveNet
	oldSnap := c.lastSnap
	oldIP := c.lastKnownIPv4[oldDev]
	oldIfindex := c.lastKnownIndex[oldDev]
	newDev := snap.ActiveUplinkDevice()
	newNet := c.networkForDevice(newDev)

	// Always refresh cached interface metadata even if active uplink did not change.
	c.updateKnownMetadataLocked(snap)

	if newDev == "" || newDev == oldDev {
		// Check if same-name USB re-enumeration occurred on the active device without switching devices.
		newSt, hasNew := snap.Uplinks[newDev]
		if newDev != "" && hasNew && oldIfindex != 0 && newSt.Ifindex != 0 && newSt.Ifindex != oldIfindex {
			c.transitionGen++
			tgen := c.transitionGen
			c.lastSnap = snap
			c.mu.Unlock()
			return c.handleReenumeration(ctx, tgen, trig, oldNet, newDev, oldIfindex, newSt.Ifindex, oldSnap, snap)
		}
		c.lastSnap = snap
		c.mu.Unlock()
		return nil
	}

	// Active uplink changed! Supersede any in-flight transition or pending failback drain.
	if gen != 0 && gen < c.transitionGen {
		c.mu.Unlock()
		return nil
	}
	c.transitionGen++
	tgen := c.transitionGen
	if c.activeCancel != nil {
		c.activeCancel()
		c.activeCancel = nil
	}
	if c.drainCancel != nil {
		c.drainCancel()
		c.drainCancel = nil
	}
	transCtx, transCancel := context.WithCancel(ctx)
	c.activeCancel = transCancel

	direction := c.classifyDirection(oldNet, newNet)
	c.lastActiveDev = newDev
	c.lastActiveNet = newNet
	c.lastSnap = snap
	c.eventSeq++
	eventID := fmt.Sprintf("hf-%d-%d", trig.ObservedAt.Unix(), c.eventSeq)
	c.mu.Unlock()

	defer transCancel()
	ev := c.executeTransition(transCtx, ctx, tgen, eventID, direction, trig, oldNet, oldDev, oldIfindex, oldIP, newNet, newDev, oldSnap, snap)
	if ev != nil && c.sink != nil {
		_ = c.sink.Emit(*ev)
	}
	return ev
}

func (c *Coordinator) handleReenumeration(
	ctx context.Context,
	gen uint64,
	trig TransitionTrigger,
	netName, dev string,
	oldIdx, newIdx int,
	oldSnap, snap Snapshot,
) *Event {
	effectiveMode := c.EffectiveMode()
	enforceQuarantine := effectiveMode == policy.HandoffModeActive
	g, err := c.guard.VerifyTarget(ctx, netName, dev, enforceQuarantine)
	ev := c.newBaseEvent(gen, fmt.Sprintf("hf-reenum-%d", gen), DirectionSwitch, "ifindex_reenumerated", trig,
		UplinkRef{Network: netName, Device: dev, Ifindex: oldIdx},
		UplinkRef{Network: netName, Device: dev, Ifindex: newIdx},
		oldSnap, snap,
	)
	if err != nil {
		ev.GuardStatus = GuardStatusUnknown
		ev.GuardReason = err.Error()
		ev.Action = "skipped_guard_check_error"
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = "guard_verify_error"
	} else if !g.Protected {
		if g.Quarantined {
			ev.GuardStatus = GuardStatusQuarantined
			ev.Action = "quarantine_unprotected"
		} else {
			ev.GuardStatus = GuardStatusUnprotected
			ev.Action = "skipped_unprotected"
		}
		ev.GuardReason = g.Reason
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = "target_uplink_unprotected"
	} else {
		ev.GuardStatus = GuardStatusVerified
		ev.Action = "verified_reenumerated_uplink"
		ev.Confidence = ConfidenceConfirmed
	}
	if c.sink != nil {
		_ = c.sink.Emit(ev)
	}
	return &ev
}

func (c *Coordinator) executeTransition(
	ctx context.Context,
	parentCtx context.Context,
	gen uint64,
	eventID, direction string,
	trig TransitionTrigger,
	oldNet, oldDev string,
	oldIfindex int,
	oldIP netip.Addr,
	newNet, newDev string,
	oldSnap, snap Snapshot,
) *Event {
	newIdx := 0
	if st, ok := snap.Uplinks[newDev]; ok {
		newIdx = st.Ifindex
	}
	ev := c.newBaseEvent(gen, eventID, direction, trig.Reason, trig,
		UplinkRef{Network: oldNet, Device: oldDev, Ifindex: oldIfindex},
		UplinkRef{Network: newNet, Device: newDev, Ifindex: newIdx},
		oldSnap, snap,
	)
	routeSeen := c.nowFn().Sub(trig.ObservedAt).Milliseconds()
	if routeSeen < 0 {
		routeSeen = 0
	}
	ev.RouteSeenMS = &routeSeen

	effectiveMode := c.EffectiveMode()
	ev.EffectiveMode = effectiveMode

	// Step 1: Verify target uplink guard independently of absent old uplink.
	enforceQuarantine := effectiveMode == policy.HandoffModeActive
	g, gErr := c.guard.VerifyTarget(ctx, newNet, newDev, enforceQuarantine)
	if gErr != nil {
		ev.GuardStatus = GuardStatusUnknown
		ev.GuardReason = gErr.Error()
		ev.Action = "skipped_unprotected"
		ev.SkipReason = "guard_verify_error"
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = "guard_verify_error"
		return &ev
	}
	if !g.Protected {
		if g.Quarantined {
			ev.GuardStatus = GuardStatusQuarantined
			ev.Action = "quarantine_unprotected"
		} else {
			ev.GuardStatus = GuardStatusUnprotected
			ev.Action = "skipped_unprotected"
		}
		ev.GuardReason = g.Reason
		ev.SkipReason = "target_uplink_unprotected"
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = "target_uplink_unprotected"
		return &ev
	}
	ev.GuardStatus = GuardStatusVerified

	// Step 2: Re-check generation and live route right before taking any action.
	if c.isSuperseded(gen) || ctx.Err() != nil {
		ev.Action = "aborted_superseded"
		ev.SkipReason = "superseded_by_newer_transition"
		ev.Confidence = ConfidenceUnobserved
		return &ev
	}
	confirmSnap, err := c.snap.Snapshot(ctx, trig.Origin)
	if err == nil && confirmSnap.ActiveUplinkDevice() != newDev {
		ev.Action = "aborted_superseded"
		ev.SkipReason = "route_changed_before_action"
		ev.Confidence = ConfidenceUnobserved
		return &ev
	}

	// Step 3: Observe-only or unconfirmed handover -> inspect candidates with ZERO side effects.
	if effectiveMode != policy.HandoffModeActive {
		c.populateDryRunCandidates(ctx, &ev, direction, oldDev, oldIP)
		if c.mode == policy.HandoffModeActive && !c.hcfg.HandoverConfirmed {
			ev.Action = "skipped_handover_unconfirmed"
			ev.SkipReason = "handover_unconfirmed"
			ev.Confidence = ConfidenceDegraded
			ev.ConfidenceReason = "legacy_cleanup_handover_unconfirmed"
		} else {
			ev.Action = "observe_only"
			ev.Confidence = ConfidenceConfirmed
		}
		return &ev
	}

	// Step 4: Active mode handling by direction.
	if direction == DirectionFailback {
		if c.hcfg.FailbackDrainSec <= 0 {
			ev.Action = "failback_no_drain_configured"
			ev.SkipReason = "failback_drain_disabled"
			ev.Confidence = ConfidenceConfirmed
			return &ev
		}
		ev.Action = "failback_drain_scheduled"
		ev.Confidence = ConfidenceConfirmed
		c.scheduleFailbackDrain(parentCtx, gen, eventID, trig.ObservedAt, oldNet, oldDev, oldIfindex, oldIP, newNet, newDev, newIdx)
		return &ev
	}

	// Failover (or unclassified switch): execute targeted cleanup of reliably attributed old-uplink flows.
	c.executeActiveCleanup(ctx, &ev, CleanupRequest{
		OldDevice:         oldDev,
		OldSourceIP:       oldIP,
		ProxyProcesses:    c.hcfg.EffectiveProxyProcesses(),
		ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
		DryRun:            false,
	}, oldDev, oldIP)

	// Step 5: Optional controlled business-recovery probe through the proxy.
	if c.prober != nil && c.cfg.Handoff != nil && c.cfg.Handoff.ReadinessProbe != nil {
		if !c.isSuperseded(gen) {
			pr := c.prober.Probe(ctx, c.cfg, trig.ObservedAt)
			ev.ProxyTCPMS = pr.ProxyTCPMS
			ev.ProxyReadyMS = pr.ProxyReadyMS
			if pr.Attempted {
				if pr.Succeeded {
					if ev.Confidence != ConfidenceDegraded {
						ev.Confidence = ConfidenceConfirmed
					}
				} else {
					ev.Confidence = pr.Confidence
					ev.ConfidenceReason = pr.ConfidenceReason
				}
			} else if pr.Confidence == ConfidenceDegraded {
				ev.Confidence = ConfidenceDegraded
				ev.ConfidenceReason = pr.ConfidenceReason
			}
		}
	}

	return &ev
}

func (c *Coordinator) scheduleFailbackDrain(
	parentCtx context.Context,
	gen uint64,
	parentEventID string,
	switchStart time.Time,
	oldNet, oldDev string,
	oldIfindex int,
	oldIP netip.Addr,
	newNet, newDev string,
	newIdx int,
) {
	drainCtx, cancel := context.WithCancel(parentCtx)
	c.mu.Lock()
	if c.drainCancel != nil {
		c.drainCancel()
	}
	c.drainCancel = cancel
	drainDuration := time.Duration(c.hcfg.FailbackDrainSec) * time.Second
	c.mu.Unlock()

	go func() {
		defer cancel()
		timer := time.NewTimer(drainDuration)
		defer timer.Stop()
		select {
		case <-drainCtx.Done():
			return
		case <-timer.C:
		}
		if c.isSuperseded(gen) {
			return
		}
		ev := c.runFailbackDrainCleanup(drainCtx, gen, parentEventID+"-drain", switchStart, oldNet, oldDev, oldIfindex, oldIP, newNet, newDev, newIdx)
		if ev != nil && c.sink != nil {
			_ = c.sink.Emit(*ev)
		}
	}()
}

func (c *Coordinator) runFailbackDrainCleanup(
	ctx context.Context,
	gen uint64,
	eventID string,
	switchStart time.Time,
	oldNet, oldDev string,
	oldIfindex int,
	oldIP netip.Addr,
	newNet, newDev string,
	newIdx int,
) *Event {
	snap, err := c.snap.Snapshot(ctx, OriginFailbackDrain)
	if err != nil {
		return nil
	}
	ev := Event{
		Schema:                   EventSchemaVersion,
		Timestamp:                c.nowFn().UTC().Format(time.RFC3339Nano),
		ClockDomain:              "monotonic",
		ObservationOrigin:        OriginFailbackDrain,
		EventID:                  eventID,
		Generation:               gen,
		Direction:                DirectionFailback,
		TriggerReason:            "failback_drain_deadline",
		Mode:                     c.mode,
		EffectiveMode:            c.EffectiveMode(),
		OldUplink:                UplinkRef{Network: oldNet, Device: oldDev, Ifindex: oldIfindex},
		NewUplink:                UplinkRef{Network: newNet, Device: newDev, Ifindex: newIdx},
		ExternalLeakVerification: "unverified",
	}
	drainMS := c.nowFn().Sub(switchStart).Milliseconds()
	if drainMS < 0 {
		drainMS = 0
	}
	ev.DrainMS = &drainMS

	// Re-verify active route and target guard before touching any residual connections.
	if c.isSuperseded(gen) || snap.ActiveUplinkDevice() != newDev {
		ev.GuardStatus = GuardStatusUnknown
		ev.Action = "aborted_superseded"
		ev.SkipReason = "route_changed_during_drain"
		ev.Confidence = ConfidenceUnobserved
		return &ev
	}
	g, gErr := c.guard.VerifyTarget(ctx, newNet, newDev, false)
	if gErr != nil || !g.Protected {
		ev.GuardStatus = GuardStatusUnprotected
		if gErr != nil {
			ev.GuardReason = gErr.Error()
		} else {
			ev.GuardReason = g.Reason
		}
		ev.Action = "skipped_unprotected"
		ev.SkipReason = "target_uplink_unprotected"
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = "target_uplink_unprotected"
		return &ev
	}
	ev.GuardStatus = GuardStatusVerified

	// On failback, the backup uplink (e.g. corporate wired) is still UP and carries intranet/management traffic.
	// Only clean residual sockets strictly scoped to known approved ProxyEndpoints.
	proxyEndpoints := c.hcfg.ProxyEndpointPrefixes()
	if len(proxyEndpoints) == 0 {
		ev.Action = "failback_drain_skipped"
		ev.SkipReason = "proxy_endpoints_unconfigured"
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = "cannot_isolate_backup_proxy_sockets_without_proxy_endpoints"
		return &ev
	}

	c.executeActiveCleanup(ctx, &ev, CleanupRequest{
		OldDevice:         oldDev,
		OldSourceIP:       oldIP,
		ProxyProcesses:    c.hcfg.EffectiveProxyProcesses(),
		ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
		OnlyDestinations:  proxyEndpoints,
		DryRun:            false,
	}, oldDev, oldIP)
	ev.Action = "failback_drain_cleanup"
	return &ev
}

func (c *Coordinator) populateDryRunCandidates(ctx context.Context, ev *Event, direction, oldDev string, oldIP netip.Addr) {
	var onlyDst []netip.Prefix
	if direction == DirectionFailback {
		onlyDst = c.hcfg.ProxyEndpointPrefixes()
	}
	if c.cleaner != nil && oldIP.IsValid() {
		if direction == DirectionFailback && len(onlyDst) == 0 {
			ev.SkipReason = "proxy_endpoints_unconfigured"
		} else {
			res := c.cleaner.InspectAndClean(ctx, CleanupRequest{
				OldDevice:         oldDev,
				OldSourceIP:       oldIP,
				ProxyProcesses:    c.hcfg.EffectiveProxyProcesses(),
				ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
				OnlyDestinations:  onlyDst,
				DryRun:            true,
			})
			ev.CandidateCount += res.SocketCandidates + res.ConntrackCandidates
			ev.RemainingCount = ev.CandidateCount
			if res.SkippedReason != "" && ev.SkipReason == "" {
				ev.SkipReason = res.SkippedReason
			}
		}
	}
	if c.mihomo != nil {
		if snap, err := c.mihomo.Connections(ctx); err == nil {
			attr := proxy.AttributeMihomoConnections(snap.Connections, proxy.AttributionRequest{
				OldDevice:         oldDev,
				OldSourceIP:       oldIP,
				ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
			})
			ev.CandidateCount += len(attr.MatchedIDs)
			if attr.SkipReason != "" && ev.SkipReason == "" {
				ev.SkipReason = attr.SkipReason
			}
		}
	}
}

func (c *Coordinator) executeActiveCleanup(ctx context.Context, ev *Event, req CleanupRequest, oldDev string, oldIP netip.Addr) {
	ev.Action = "targeted_cleanup"
	degradedReasons := []string{}

	// 1. Kernel-level strictly attributed old-source proxy socket & conntrack cleanup.
	if c.cleaner != nil {
		if !oldIP.IsValid() {
			degradedReasons = append(degradedReasons, "old_source_ip_unknown")
			ev.SkipReason = "old_source_ip_unknown"
		} else {
			res := c.cleaner.InspectAndClean(ctx, req)
			ev.CandidateCount += res.SocketCandidates + res.ConntrackCandidates
			ev.SocketClosedCount = res.SocketsClosed
			ev.ConntrackClosedCount = res.ConntrackClosed
			ev.ClosedCount += res.SocketsClosed + res.ConntrackClosed
			ev.RemainingCount += res.SocketsRemaining + res.ConntrackRemaining
			if res.SkippedReason != "" {
				degradedReasons = append(degradedReasons, res.SkippedReason)
				if ev.SkipReason == "" {
					ev.SkipReason = res.SkippedReason
				}
			}
			if res.Error != "" {
				degradedReasons = append(degradedReasons, "kernel_cleanup_error")
			}
		}
	}

	// 2. External Mihomo controller attribution & targeted per-ID deletion (never guesses, never bulk-deletes).
	if c.mihomo != nil {
		snap, err := c.mihomo.Connections(ctx)
		if err != nil {
			degradedReasons = append(degradedReasons, "mihomo_connections_error")
			if ev.SkipReason == "" {
				ev.SkipReason = "mihomo_controller_unavailable"
			}
		} else {
			attr := proxy.AttributeMihomoConnections(snap.Connections, proxy.AttributionRequest{
				OldDevice:         oldDev,
				OldSourceIP:       oldIP,
				ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
			})
			ev.CandidateCount += len(attr.MatchedIDs)
			if len(attr.MatchedIDs) > 0 {
				closeRep := c.mihomo.CloseAndVerify(ctx, attr.MatchedIDs)
				ev.MihomoClosedCount = closeRep.Closed
				ev.ClosedCount += closeRep.Closed
				ev.RemainingCount += closeRep.Remaining
				if !closeRep.Verified || closeRep.Failed > 0 || closeRep.Remaining > 0 {
					degradedReasons = append(degradedReasons, "mihomo_close_incomplete")
				}
			}
			if attr.UnattributableCount > 0 {
				// Never report skipped unattributable Mihomo sessions as succeeded.
				ev.RemainingCount += attr.UnattributableCount
				if ev.SkipReason == "" {
					ev.SkipReason = attr.SkipReason
				}
				degradedReasons = append(degradedReasons, attr.SkipReason)
			}
		}
	}

	if len(degradedReasons) > 0 {
		ev.Confidence = ConfidenceDegraded
		ev.ConfidenceReason = joinUnique(degradedReasons)
	} else {
		ev.Confidence = ConfidenceConfirmed
	}
}

func (c *Coordinator) newBaseEvent(
	gen uint64,
	eventID, direction, triggerReason string,
	trig TransitionTrigger,
	oldRef, newRef UplinkRef,
	oldSnap, newSnap Snapshot,
) Event {
	if triggerReason == "" {
		triggerReason = "uplink_route_changed"
	}
	return Event{
		Schema:                   EventSchemaVersion,
		Timestamp:                c.nowFn().UTC().Format(time.RFC3339Nano),
		ClockDomain:              "monotonic",
		ObservationOrigin:        trig.Origin,
		EventID:                  eventID,
		Generation:               gen,
		Direction:                direction,
		TriggerReason:            triggerReason,
		Mode:                     c.mode,
		EffectiveMode:            c.EffectiveMode(),
		OldUplink:                oldRef,
		NewUplink:                newRef,
		KernelGuardDropsDelta:    computeDropsDelta(oldSnap.KernelDrops, newSnap.KernelDrops),
		ExternalLeakVerification: "unverified",
	}
}

func (c *Coordinator) recordSnapshotLocked(snap Snapshot) {
	c.lastSnap = snap
	c.lastActiveDev = snap.ActiveUplinkDevice()
	c.lastActiveNet = c.networkForDevice(c.lastActiveDev)
	c.updateKnownMetadataLocked(snap)
}

func (c *Coordinator) updateKnownMetadataLocked(snap Snapshot) {
	for dev, st := range snap.Uplinks {
		if st.IPv4.IsValid() {
			c.lastKnownIPv4[dev] = st.IPv4
		}
		if st.Ifindex > 0 {
			c.lastKnownIndex[dev] = st.Ifindex
		}
	}
}

func (c *Coordinator) isSuperseded(gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return gen != c.transitionGen
}

func (c *Coordinator) networkForDevice(dev string) string {
	if dev == "" {
		return ""
	}
	if u, ok := c.cfg.FindUplinkByDevice(dev); ok {
		return u.Network
	}
	return ""
}

func (c *Coordinator) classifyDirection(oldNet, newNet string) string {
	if c.hcfg.PrimaryNetwork != "" && c.hcfg.BackupNetwork != "" {
		if oldNet == c.hcfg.PrimaryNetwork && newNet == c.hcfg.BackupNetwork {
			return DirectionFailover
		}
		if oldNet == c.hcfg.BackupNetwork && newNet == c.hcfg.PrimaryNetwork {
			return DirectionFailback
		}
	}
	return DirectionSwitch
}

func computeDropsDelta(before, after map[string]uint64) uint64 {
	var total uint64
	for k, v := range after {
		if prev := before[k]; v >= prev {
			total += v - prev
		} else {
			total += v
		}
	}
	return total
}

func joinUnique(items []string) string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	res := ""
	for i, s := range out {
		if i > 0 {
			res += ","
		}
		res += s
	}
	return res
}
