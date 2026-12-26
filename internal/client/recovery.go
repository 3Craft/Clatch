package client

import (
	"context"
	"slices"
	"time"
)

// RecoveryOptions contains user preferences only. Actual authorizations live
// in the administrator-owned policy and are never inferred from this file.
type RecoveryOptions struct {
	Monitor, ObserveNodes            bool
	FastReconnect                    bool `json:",omitempty"`
	Node, ConfigPath                 string
	Port, Interval, Settle, Failures int
}

// ReconnectReport deliberately excludes addresses, node names and session IDs.
type ReconnectReport struct {
	When               time.Time
	From, To           string
	Elapsed            time.Duration
	Closed, Candidates int
	Skipped            string
	Polling            bool
}

type reconnectHost interface {
	WatchReconnect(context.Context, func(ReconnectReport))
}

// This observer is independent of the slow diagnostic timer and manual checks.
// A new observer starts with no remembered network or pending connections.
func (c *Controller) syncReconnect() {
	h, ok := c.unix.(reconnectHost)
	s := &c.state
	if !ok || c.closed || !s.Mac || !c.recovery.opts.FastReconnect ||
		s.Status.CanResume || s.Status.ExternalTrial || s.Status.State != "healthy" ||
		s.Busy == Pause || s.Busy == StartTrial || s.Busy == RollbackTrial {
		if c.cancelReconnect != nil {
			c.cancelReconnect()
			c.cancelReconnect = nil
		}
		return
	}
	if c.cancelReconnect != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelReconnect = cancel
	go h.WatchReconnect(ctx, func(r ReconnectReport) {
		c.dispatch(func() {
			if ctx.Err() == nil && !c.closed {
				c.state.Reconnect = r
				c.publish()
			}
		})
	})
}

func (o RecoveryOptions) Defaults() RecoveryOptions {
	if o.Port == 0 {
		o.Port = 7890
	}
	if o.Interval == 0 {
		o.Interval = 30
	}
	if o.Settle == 0 {
		o.Settle = 3
	}
	if o.Failures == 0 {
		o.Failures = 3
	}
	return o
}

func (o RecoveryOptions) Valid() bool {
	return o.Port > 0 && o.Port <= 65535 && o.Interval >= 10 && o.Interval <= 600 && o.Settle >= 1 && o.Settle <= 30 && o.Failures >= 1 && o.Failures <= 10
}

type NodeCheck struct {
	IP       string
	Decision string
}
type RecoveryEvent struct {
	When                            time.Time
	RulesRestored, AddressesUpdated bool
}

type RecoveryReport struct {
	Checked  time.Time
	Host     string
	Nodes    []string
	Results  []NodeCheck
	Followed map[string][]string

	Observed, WatchStopped, UpstreamWaiting     bool
	LocalProxy, Network, TrustedTUN             bool
	ReaderOK, RulesOK, Paused                   bool
	InvalidNode, ConfigFailed, ResolutionFailed bool

	Consecutive int
	Alert       bool
	History     []RecoveryEvent
}

func (r RecoveryReport) Issue() string {
	switch {
	case r.Paused:
		return "paused"
	case !r.Network:
		return "offline"
	case !r.LocalProxy:
		return "proxy"
	case !r.ReaderOK:
		return "reader"
	case !r.RulesOK:
		return "rules"
	case r.InvalidNode:
		return "invalid"
	case r.ResolutionFailed:
		return "dns"
	}
	for _, v := range r.Results {
		if v.Decision == "deny_egress" {
			return "denied"
		}
		if v.Decision != "allow_direct" {
			return "unknown"
		}
	}
	for _, ips := range r.Followed {
		if len(ips) == 0 {
			return "dns"
		}
	}
	if r.UpstreamWaiting {
		return "connecting"
	}
	if r.WatchStopped {
		return "watch"
	}
	if len(r.Results) == 0 {
		return "select"
	}
	return "allowed"
}

type RecoveryHost interface {
	NetworkKey(context.Context) string
	InspectNode(context.Context, RecoveryOptions, bool) (RecoveryReport, Status, Whitelist)
	SetFollow(context.Context, string, bool) (Whitelist, error)
	RepairRules(context.Context) (Status, error)
}

type recoverySession struct {
	opts          RecoveryOptions
	timer         *time.Timer
	cancel        context.CancelFunc
	revision      uint64
	key           string
	sampled, next time.Time
	history       []RecoveryEvent
}

// Observe only local network identity until a change has settled. Wall clock
// gaps also catch sleep/wake on systems whose monotonic clock stops in sleep.
func (r *recoverySession) due(now time.Time, key string) (bool, bool) {
	changed := !r.sampled.IsZero() && (r.key != key || now.Unix()-r.sampled.Unix() > 12)
	r.key, r.sampled = key, now
	if changed {
		r.next = now.Add(time.Duration(r.opts.Settle) * time.Second)
	}
	return !now.Before(r.next), changed
}

func (c *Controller) stopRecovery() {
	r := &c.recovery
	r.revision++
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	c.state.Inspecting = false
}

func (c *Controller) ConfigureRecovery(opts RecoveryOptions) {
	if c.closed || !c.state.Mac {
		return
	}
	c.stopRecovery()
	opts = opts.Defaults()
	if !opts.Valid() {
		opts = RecoveryOptions{}.Defaults()
	}
	if c.recovery.opts.FastReconnect != opts.FastReconnect {
		c.state.Reconnect = ReconnectReport{}
	}
	c.recovery = recoverySession{revision: c.recovery.revision, opts: opts}
	c.state.Recovery = nil
	c.armRecovery()
	c.publish()
}

func (c *Controller) armRecovery() {
	r := &c.recovery
	if c.closed || !r.opts.Monitor || r.timer != nil || r.cancel != nil {
		return
	}
	revision := r.revision
	delay := 3 * time.Second
	if until := time.Until(r.next); until > 0 && until < delay {
		delay = until
	}
	r.timer = time.AfterFunc(delay, func() {
		c.dispatch(func() {
			if c.closed || revision != r.revision {
				return
			}
			r.timer = nil
			if c.state.Locked() || c.state.Status.CanResume || c.state.Status.State == "pending" {
				c.armRecovery()
				return
			}
			c.inspectNode(false, false)
		})
	})
}

func (c *Controller) DiagnoseNode(discover bool) { c.inspectNode(true, discover) }
func (c *Controller) inspectNode(manual, discover bool) {
	h, ok := c.unix.(RecoveryHost)
	if !ok || c.closed || !c.state.Mac || c.state.Locked() || c.state.Inspecting {
		return
	}
	c.stopRecovery()
	r := &c.recovery
	rev, opts := r.revision, r.opts.Defaults()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	r.cancel = cancel
	if manual {
		c.state.Inspecting = true
		c.publish()
	}
	// The worker owns a copy of the debounce state. Only the main loop commits
	// a completed sample, and only if no newer operation has cancelled it.
	sample := *r
	go func() {
		defer cancel()
		key := h.NetworkKey(ctx)
		now := time.Now()
		due, changed := sample.due(now, key)
		check := manual || due
		var report RecoveryReport
		var status Status
		var list Whitelist
		if check {
			sample.next = now.Add(time.Duration(opts.Interval) * time.Second)
			report, status, list = h.InspectNode(ctx, opts, discover)
			report.Network = key != ""
			report.Checked = time.Now()
			report.WatchStopped = len(report.Followed) > 0 && status.WatchService != "loaded"
		}
		c.dispatch(func() {
			if c.closed || rev != r.revision {
				return
			}
			r.cancel = nil
			c.state.Inspecting = false
			defer c.armRecovery()
			if c.state.Locked() {
				if manual {
					c.publish()
				}
				return
			}
			r.key, r.sampled, r.next = sample.key, sample.sampled, sample.next
			if changed {
				resumeScore := c.scoreSession.auto && (c.scoreSession.timer != nil || c.state.Scoring)
				c.stopScore()
				if resumeScore {
					c.scheduleScore(c.scoreSession.revision)
				}
				c.state.resetDiagnostics()
				c.state.Recovery = nil
			}
			if check {
				report.updateHistory(c.state.Recovery, opts, discover, r.history)
				r.history = report.History
				c.state.Recovery = &report
				if status.State != "" {
					c.state.Status = status
					c.state.Updated = report.Checked
				} else if !report.ReaderOK && !c.state.Status.CanResume {
					c.state.invalidate()
				}
				if list.Networks != nil && c.state.Networks == nil {
					c.state.setWhitelist(list)
				}
			}
			if check || changed {
				c.publish()
			}
		})
	}()
}

func (report *RecoveryReport) updateHistory(last *RecoveryReport, opts RecoveryOptions, discover bool, history []RecoveryEvent) {
	report.History = history
	if last != nil {
		if !discover && !opts.ObserveNodes {
			report.Nodes = last.Nodes
			report.ConfigFailed = last.ConfigFailed
		}
		if last.Issue() == report.Issue() {
			report.Consecutive = last.Consecutive
		}
		if last.ReaderOK && report.ReaderOK && !last.Paused && !report.Paused {
			event := RecoveryEvent{When: report.Checked, RulesRestored: !last.RulesOK && report.RulesOK, AddressesUpdated: bindingsChanged(last.Followed, report.Followed)}
			if event.RulesRestored || event.AddressesUpdated {
				report.History = append([]RecoveryEvent{event}, history[:min(9, len(history))]...)
			}
		}
	}
	switch report.Issue() {
	case "allowed", "paused", "select":
		report.Consecutive = 0
	default:
		report.Consecutive++
		report.Alert = report.Consecutive >= opts.Failures
	}
}

func bindingsChanged(old, next map[string][]string) bool {
	for host, ips := range next {
		if prev, ok := old[host]; ok && len(ips) > 0 && !slices.Equal(ips, prev) {
			return true
		}
	}
	return false
}
