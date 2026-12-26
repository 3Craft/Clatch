package handoff

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
)

// Coordinator implements the routed-WAN uplink handoff state machine:
// baseline tracking, debounce & flapping suppression, pre-action guard/route verification,
// guard enforcement, old-uplink previews and sanitized NDJSON events.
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

	mu             sync.Mutex
	baselineReady  bool
	lastSnap       Snapshot
	lastActiveDev  string
	lastActiveNet  string
	lastKnownIPv4  map[string]netip.Addr
	lastKnownIndex map[string]int
	debounceSeq    uint64
	transitionGen  uint64
	eventSeq       uint64
	debounceCancel context.CancelFunc
	activeCancel   context.CancelFunc
	drainCancel    context.CancelFunc
	snapshotMu     sync.Mutex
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
		if deps.ModeOverride == policy.HandoffModeActive && mode != policy.HandoffModeActive {
			return nil, fmt.Errorf("active handoff requires explicit configuration")
		}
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
	if snap.ProxyRouteUnknown {
		rep.Issues = append(rep.Issues, "configured proxy endpoints have missing, split or unknown routes")
	}
	if c.EffectiveMode() == policy.HandoffModeActive {
		rep.Warnings = append(rep.Warnings, "active handoff enforces guards and previews connections only; socket retirement belongs to clatch reconnect")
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
					ms.AttributionNote = "controller lacks unambiguous egress evidence; logical sessions remain untouched"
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
	if c.debounceCancel != nil {
		// Use a bounded window from the first trigger. Busy links and fallback
		// polls must not continually delay work or rewrite the observation time.
		c.mu.Unlock()
		return
	}
	c.debounceSeq++
	seq := c.debounceSeq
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
			c.mu.Lock()
			if seq == c.debounceSeq {
				c.debounceCancel = nil
			}
			c.mu.Unlock()
			return
		case <-timer.C:
			_ = c.evaluateAfterDebounce(ctx, seq, trig)
		}
	}()
}

func (c *Coordinator) evaluateAfterDebounce(parentCtx context.Context, seq uint64, trig TransitionTrigger) *Event {
	c.mu.Lock()
	stale := seq != c.debounceSeq
	if !stale {
		c.debounceCancel = nil
	}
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

	// Serialize observation and baseline updates, not probes or guard checks.
	c.snapshotMu.Lock()
	snap, err := c.snap.Snapshot(ctx, trig.Origin)
	c.mu.Lock()
	c.snapshotMu.Unlock()
	if err != nil || ctx.Err() != nil {
		c.cancelPendingLocked()
		c.mu.Unlock()
		return nil
	}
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
		if newDev == "" {
			c.cancelPendingLocked()
		}
		// Check if same-name USB re-enumeration occurred on the active device without switching devices.
		newSt, hasNew := snap.Uplinks[newDev]
		if newDev != "" && hasNew && oldIfindex != 0 && newSt.Ifindex != 0 && newSt.Ifindex != oldIfindex {
			c.cancelPendingLocked()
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
	c.cancelPendingLocked()
	tgen := c.transitionGen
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

func (c *Coordinator) cancelPendingLocked() {
	c.transitionGen++
	if c.activeCancel != nil {
		c.activeCancel()
		c.activeCancel = nil
	}
	if c.drainCancel != nil {
		c.drainCancel()
		c.drainCancel = nil
	}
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
		if effectiveMode == policy.HandoffModeObserve {
			c.previewConnections(ctx, &ev, oldDev, oldIP)
		}
		return &ev
	}
	ev.GuardStatus = GuardStatusVerified

	// Re-check the exact interface, not only its potentially reused name.
	confirm, err := c.snap.Snapshot(ctx, trig.Origin)
	if err != nil || c.isSuperseded(gen) || ctx.Err() != nil || !usableTarget(confirm, newDev, newIdx) ||
		!g.CommonOK || !g.Present || g.Ifindex != newIdx || confirm.Uplinks[newDev].IPv4 != snap.Uplinks[newDev].IPv4 {
		ev.Action = "aborted_superseded"
		ev.SkipReason = "route_unconfirmed"
		ev.Confidence = ConfidenceUnobserved
		return &ev
	}

	if effectiveMode != policy.HandoffModeActive {
		ev.Action = "observe_only"
		ev.Confidence = ConfidenceEstimated
		if c.mode == policy.HandoffModeActive && !c.hcfg.HandoverConfirmed {
			ev.Action = "skipped_handover_unconfirmed"
			ev.SkipReason = "handover_unconfirmed"
		}
		c.previewConnections(ctx, &ev, oldDev, oldIP)
		return &ev
	}

	// Active mode enforces the guard. Connection handling remains read-only.
	// Start any configured readiness probe immediately so slow read-only socket/conntrack
	// previews never add artificial latency to business recovery measurement.
	ev.Confidence = ConfidenceEstimated
	var probeCh chan ProbeResult
	switch direction {
	case DirectionFailback:
		if c.hcfg.FailbackDrainSec > 0 {
			ev.Action = "failback_drain_scheduled"
			c.scheduleFailbackDrain(parentCtx, gen, eventID, trig.ObservedAt, oldNet, oldDev, oldIfindex, oldIP, newNet, newDev, newIdx)
		} else {
			ev.Action = "failback_no_drain_configured"
		}
	case DirectionFailover:
		ev.Action = "failover_preview"
	default:
		ev.Action = "unclassified_route_change"
		ev.Confidence = ConfidenceUnobserved
		return &ev
	}
	if c.prober != nil && c.hcfg.ReadinessProbe != nil && !c.isSuperseded(gen) && ctx.Err() == nil {
		probeCh = make(chan ProbeResult, 1)
		go func() {
			probeCh <- c.prober.Probe(ctx, c.cfg, trig.ObservedAt)
		}()
	}
	if direction == DirectionFailover {
		c.previewConnections(ctx, &ev, oldDev, oldIP)
	}
	if probeCh != nil {
		pr := <-probeCh
		if c.isSuperseded(gen) || ctx.Err() != nil {
			// Guard verification and transition handling already completed; only the
			// observational readiness probe was interrupted by a newer transition.
			ev.Confidence = ConfidenceUnobserved
			ev.ConfidenceReason = joinUnique([]string{ev.ConfidenceReason, "probe_cancelled"})
		} else {
			ev.LocalProxyTCPMS, ev.ProxyTCPMS, ev.ProxyReadyMS = pr.LocalProxyTCPMS, pr.ProxyTCPMS, pr.ProxyReadyMS
			if !pr.Succeeded {
				ev.Confidence = pr.Confidence
				ev.ConfidenceReason = joinUnique([]string{ev.ConfidenceReason, pr.ConfidenceReason})
			}
		}
	}
	return &ev
}

func usableTarget(snap Snapshot, dev string, idx int) bool {
	st, ok := snap.Uplinks[dev]
	return ok && snap.ActiveUplinkDevice() == dev && idx > 0 && st.Ifindex == idx && st.Present && st.Up && st.Carrier && st.IPv4.Is4()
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
	if c.transitionGen != gen || parentCtx.Err() != nil {
		c.mu.Unlock()
		cancel()
		return
	}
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

	if ctx.Err() != nil || c.isSuperseded(gen) || !usableTarget(snap, newDev, newIdx) || g.Ifindex != newIdx {
		ev.Action = "aborted_superseded"
		ev.SkipReason = "stale_drain"
		ev.Confidence = ConfidenceUnobserved
		return &ev
	}
	ev.Action = "failback_drain_preview"
	ev.Confidence = ConfidenceEstimated
	c.previewConnections(ctx, &ev, oldDev, oldIP)
	return &ev
}

// previewConnections has no authority to close a socket or proxy session.
// Socket candidates, matching conntrack rows and Mihomo hints overlap and
// therefore must not be summed. Only the separate reconnect helper pins fds.
func (c *Coordinator) previewConnections(ctx context.Context, ev *Event, oldDev string, oldIP netip.Addr) {
	reasons := []string{}
	if ev.SkipReason != "" {
		reasons = append(reasons, ev.SkipReason)
	}
	hosts, err := endpointHosts(&c.hcfg)
	switch {
	case !oldIP.Is4():
		reasons = append(reasons, "old_source_ip_unknown")
	case err != nil:
		reasons = append(reasons, "proxy_endpoints_not_hosts")
	case len(hosts) == 0:
		reasons = append(reasons, "proxy_endpoints_unconfigured")
	case c.cleaner != nil:
		res := c.cleaner.InspectAndClean(ctx, CleanupRequest{
			OldDevice: oldDev, OldSourceIP: oldIP, ProxyProcesses: c.hcfg.EffectiveProxyProcesses(),
			ProtectedPrefixes: c.hcfg.ProtectedPrefixList(), OnlyDestinations: hosts, DryRun: true,
		})
		ev.CandidateCount = res.SocketCandidates
		ev.RemainingCount = res.SocketCandidates
		ev.ConntrackMatches = res.ConntrackCandidates
		if res.SkippedReason != "" {
			reasons = append(reasons, res.SkippedReason)
		}
		if res.Error != "" {
			reasons = append(reasons, "kernel_inspection_error")
		}
	}
	if c.mihomo != nil && ctx.Err() == nil {
		snap, err := c.mihomo.Connections(ctx)
		if err != nil {
			reasons = append(reasons, "mihomo_controller_unavailable")
		} else {
			attr := proxy.AttributeMihomoConnections(snap.Connections, proxy.AttributionRequest{
				OldDevice: oldDev, OldSourceIP: oldIP, ProtectedPrefixes: c.hcfg.ProtectedPrefixList(),
			})
			ev.MihomoHints = len(attr.MatchedIDs)
			if attr.SkipReason != "" {
				reasons = append(reasons, attr.SkipReason)
			}
		}
	}
	if len(reasons) > 0 {
		ev.SkipReason = reasons[0]
		ev.ConfidenceReason = joinUnique(reasons)
		ev.Confidence = ConfidenceDegraded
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
