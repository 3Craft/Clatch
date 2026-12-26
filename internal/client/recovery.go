package client

import (
	"context"
	"time"
)

// RecoveryOptions contains user preferences only. Actual authorizations live
// in the administrator-owned policy and are never inferred from this file.
type RecoveryOptions struct {
	FastReconnect bool   `json:",omitempty"`
	Node          string `json:",omitempty"`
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

// This observer runs independently of manual node checks. A new observer
// starts with no remembered network or pending connections.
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

type NodeCheck struct {
	IP       string
	Decision string
}

type RecoveryReport struct {
	Checked  time.Time
	Host     string
	Nodes    []string
	Results  []NodeCheck
	Followed map[string][]string

	WatchStopped, Network, TrustedTUN           bool
	ReaderOK, RulesOK, Paused                   bool
	InvalidNode, ConfigFailed, ResolutionFailed bool
}

func (r RecoveryReport) Issue() string {
	switch {
	case r.Paused:
		return "paused"
	case !r.Network:
		return "offline"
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
	if r.WatchStopped {
		return "watch"
	}
	if len(r.Results) == 0 {
		return "select"
	}
	return "allowed"
}

type RecoveryHost interface {
	InspectNode(context.Context, string, bool) (RecoveryReport, Status, Whitelist)
	SetFollow(context.Context, string, bool) (Whitelist, error)
	RepairRules(context.Context) (Status, error)
}

type recoverySession struct {
	opts     RecoveryOptions
	cancel   context.CancelFunc
	revision uint64
}

func (c *Controller) stopRecovery() {
	r := &c.recovery
	r.revision++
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
	prev := c.recovery.opts
	if prev == opts {
		return
	}
	if prev.FastReconnect != opts.FastReconnect {
		c.state.Reconnect = ReconnectReport{}
	}
	if prev.Node != opts.Node {
		c.stopRecovery()
		c.state.Recovery = nil
	}
	c.recovery.opts = opts
	c.publish()
}

func (c *Controller) DiagnoseNode(discover bool) {
	h, ok := c.unix.(RecoveryHost)
	if !ok || c.closed || !c.state.Mac || c.state.Locked() || c.state.Inspecting {
		return
	}
	c.stopRecovery()
	r := &c.recovery
	rev, node := r.revision, r.opts.Node
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	r.cancel = cancel
	c.state.Inspecting = true
	c.publish()
	go func() {
		defer cancel()
		report, status, list := h.InspectNode(ctx, node, discover)
		report.Checked = time.Now()
		report.WatchStopped = len(report.Followed) > 0 && status.WatchService != "loaded"
		c.dispatch(func() {
			if c.closed || rev != r.revision {
				return
			}
			r.cancel = nil
			c.state.Inspecting = false
			if c.state.Locked() {
				c.publish()
				return
			}
			if !discover && c.state.Recovery != nil {
				report.Nodes = c.state.Recovery.Nodes
				report.ConfigFailed = c.state.Recovery.ConfigFailed
			}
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
			c.publish()
		})
	}()
}
