package client

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Only used to offer a previously saved node in the address picker.
type RecoveryOptions struct {
	Node string `json:",omitempty"`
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
	// A different tracked domain cannot explain this address's result.
	if r.Host != "" {
		if len(r.Results) == 0 {
			return "unknown"
		}
		return "allowed"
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
	ValidNodeDomain(string) bool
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
	if c.recovery.opts == opts {
		return
	}
	c.stopRecovery()
	c.state.Recovery = nil
	c.recovery.opts = opts
	c.publish()
}

// LookupHost accepts the same domain names as the Mac resolver. IP lookups
// also support local addresses and never need DNS.
func (c *Controller) LookupHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() {
		return ip.String()
	}
	name := strings.TrimSuffix(strings.ToLower(raw), ".")
	if h, ok := c.unix.(RecoveryHost); ok && c.state.Mac && h.ValidNodeDomain(name) {
		return name
	}
	return ""
}

func (s State) recoveryTarget(p Confirmation) (string, bool) {
	r := s.Recovery
	if r == nil {
		return "", false
	}
	switch p.Action {
	case FollowNode, UnfollowNode:
		return r.Host, true
	case RepairRules:
		return r.Host, !r.RulesOK
	case Add:
		for _, v := range r.Results {
			if v.Decision == "deny_egress" && p.CIDR == v.IP+"/32" {
				return r.Host, true
			}
		}
	}
	return "", false
}

// DiagnoseNode never stores a query in preferences. Discovery reads local
// configuration without resolving a previously entered domain.
func (c *Controller) DiagnoseNode(node string, discover bool) {
	h, ok := c.unix.(RecoveryHost)
	if !ok || c.closed || !c.state.Mac || c.state.Locked() || c.state.Inspecting {
		return
	}
	if discover {
		node = ""
	} else if node != "" && c.LookupHost(node) != node {
		return
	}
	c.stopRecovery()
	r := &c.recovery
	rev := r.revision
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	r.cancel = cancel
	c.state.clearFeedback()
	c.state.LookupAddress = node
	c.state.Explanation = nil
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
			if discover {
				// Keep synced domains selectable even after removal from a local profile.
				for name := range report.Followed {
					if host := c.LookupHost(name); host != "" {
						report.Nodes = append(report.Nodes, host)
					}
				}
				// Offer a node saved by older versions only after explicit discovery.
				if saved := c.LookupHost(r.opts.Node); saved != "" {
					report.Nodes = append(report.Nodes, saved)
				}
				slices.Sort(report.Nodes)
				report.Nodes = slices.Compact(report.Nodes)
				report.ConfigFailed = len(report.Nodes) == 0
			} else if c.state.Recovery != nil {
				report.Nodes = c.state.Recovery.Nodes
			}
			if status.State != "" {
				c.state.Status = status
				c.state.Updated = report.Checked
			} else if !report.ReaderOK && !c.state.Status.CanResume {
				c.state.invalidate()
			}
			if list.Networks != nil {
				if c.state.Networks == nil {
					c.state.setWhitelist(list)
				} else {
					c.state.FollowedNodes = maps.Clone(list.FollowedNodes)
				}
			}
			c.state.Recovery = &report
			c.publish()
		})
	}()
}
