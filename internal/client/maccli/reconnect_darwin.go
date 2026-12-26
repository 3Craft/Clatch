package maccli

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/proxy"
	"golang.org/x/sys/unix"
)

const (
	confirmAfter  = 150 * time.Millisecond
	maxTransition = 30 * time.Second
)

type vergeController interface {
	Connections(context.Context) (proxy.MihomoConnectionsSnapshot, error)
	CloseAndVerify(context.Context, []string) proxy.MihomoCloseReport
}

type sessionSnapshot struct {
	core    vergeController
	old     map[string]proxy.MihomoConnection
	skipped string
}

type reconnectWatcher struct {
	read    func() uplink
	capture func(context.Context, netip.Addr, time.Time) sessionSnapshot
	status  func(context.Context) (client.Status, error)
}

func (h *Host) WatchReconnect(ctx context.Context, report func(client.ReconnectReport)) {
	w := reconnectWatcher{currentUplink, h.captureVerge, h.Status}
	w.run(ctx, routeEvents(ctx), report)
}

// Keep the last good baseline through DHCP gaps. Capture at the first
// deviation, before a new link can accumulate connections. Consecutive events
// for the same candidate must not restart the confirmation window.
func (w reconnectWatcher) run(ctx context.Context, events <-chan struct{}, report func(client.ReconnectReport)) {
	const fallback = 3 * time.Second
	last := time.Now()
	active := w.read()
	var pending uplink
	var since time.Time
	var checked bool
	var sessions sessionSnapshot
	timer := time.NewTimer(fallback)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				events = nil
				if ctx.Err() == nil {
					report(client.ReconnectReport{Polling: true})
				}
			}
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		next := w.read()
		delay := fallback
		if events == nil {
			delay = 500 * time.Millisecond
		}
		// Do not attribute sessions across a long sleep, clock jump or outage.
		expired := now.Unix()-last.Unix() > int64(maxTransition/time.Second) || now.Unix() < last.Unix()
		if active.device == "" || next == active || expired {
			active, last = next, now
			checked, pending, sessions = false, uplink{}, sessionSnapshot{}
		} else {
			if !checked {
				checked = true
				sample, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
				sessions = w.capture(sample, active.source, last)
				cancel()
			}
			if next != pending {
				pending, since = next, now
			}
			switch {
			case next.device == "":
				delay = 250 * time.Millisecond
			case now.Sub(since) < confirmAfter:
				delay = time.Until(since.Add(confirmAfter))
			default:
				r := client.ReconnectReport{From: active.device, To: next.device, Polling: events == nil}
				// The same local address on two links cannot distinguish
				// their kernel sockets. Refresh the baseline without a write.
				if active.source == next.source {
					r.Skipped = "ambiguous"
				} else if sessions.skipped != "" {
					r.Skipped = sessions.skipped
				} else if sessions.core == nil {
					r.Skipped = "controller"
				} else if len(sessions.old) > 0 && (now.Sub(since) > time.Second || !w.guardReady(ctx)) {
					// Check after settling so a pause during debounce vetoes cleanup.
					r.Skipped = "guard"
				} else {
					w.retire(ctx, next, sessions, &r)
				}
				r.When = time.Now()
				r.Elapsed = r.When.Sub(since)
				if ctx.Err() == nil {
					report(r)
				}
				active, last = next, now
				checked, pending, sessions = false, uplink{}, sessionSnapshot{}
			}
		}
		timer.Reset(delay)
	}
}

func (w reconnectWatcher) guardReady(parent context.Context) bool {
	ctx, cancel := context.WithTimeout(parent, 450*time.Millisecond)
	defer cancel()
	st, err := w.status(ctx)
	return err == nil && st.State == "healthy" && !st.CanResume && !st.ExternalTrial && st.Verify != nil && st.Verify.PFEnabled && !st.Verify.AnchorDetached
}

func (h *Host) captureVerge(ctx context.Context, old netip.Addr, before time.Time) sessionSnapshot {
	core, pid, err := proxy.NewVergeClient(ctx)
	if err != nil {
		return sessionSnapshot{}
	}
	snap, err := core.Connections(ctx)
	if err != nil {
		return sessionSnapshot{}
	}
	data, err := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if err != nil {
		return sessionSnapshot{skipped: "tcp"}
	}
	peers := oldVergePeers(data, pid, old)
	if peers == nil {
		return sessionSnapshot{skipped: "tcp"}
	}
	types, err := core.ProxyTypes(ctx)
	if err != nil {
		return sessionSnapshot{}
	}
	return sessionSnapshot{core: core, old: selectOldSessions(snap.Connections, types, peers, before)}
}

func selectOldSessions(conns []proxy.MihomoConnection, types map[string]string, peers map[netip.Addr]bool, before time.Time) map[string]proxy.MihomoConnection {
	selected := make(map[string]proxy.MihomoConnection)
	for _, c := range conns {
		if c.ID == "" || c.Metadata.Network != "tcp" || len(c.Chains) == 0 || slices.Contains(c.Chains, "DIRECT") {
			continue
		}
		// The first chain entry is the concrete outbound. A selector name
		// or an unknown/renamed DIRECT is never evidence of proxying.
		switch types[c.Chains[0]] {
		case "Trojan", "Shadowsocks", "ShadowsocksR", "Snell", "Vmess", "Vless", "Http", "Socks5", "AnyTLS":
		default:
			continue
		}
		start, err := time.Parse(time.RFC3339Nano, c.Start)
		peer, _ := netip.ParseAddr(c.Metadata.RemoteDestination)
		if err != nil || !start.Before(before) || !peers[peer] || strings.TrimSpace(c.ID) != c.ID {
			continue
		}
		selected[c.ID] = c
	}
	return selected
}

func (w reconnectWatcher) retire(parent context.Context, next uplink, s sessionSnapshot, r *client.ReconnectReport) {
	if len(s.old) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 750*time.Millisecond)
	defer cancel()
	now, err := s.core.Connections(ctx)
	if err != nil {
		r.Skipped = "controller"
		return
	}
	var ids []string
	for _, c := range now.Connections {
		old, ok := s.old[c.ID]
		if ok && c.Start == old.Start && c.Metadata.Network == "tcp" &&
			c.Metadata.RemoteDestination == old.Metadata.RemoteDestination &&
			slices.Equal(c.Chains, old.Chains) && c.Upload == old.Upload && c.Download == old.Download {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	if ctx.Err() != nil || w.read() != next {
		r.Skipped = "changed"
		return
	}
	r.Candidates = len(ids)
	result := s.core.CloseAndVerify(ctx, ids)
	r.Closed = result.Closed
	if !result.Verified || result.Failed > 0 || result.Remaining > 0 {
		r.Skipped = "partial"
	}
}
