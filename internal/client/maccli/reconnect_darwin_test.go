package maccli

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/proxy"
)

func oldSession(id string) proxy.MihomoConnection {
	return proxy.MihomoConnection{ID: id, Start: "2020-04-02T15:04:05.123+08:00", Chains: []string{"server", "group"}, Metadata: proxy.MihomoConnectionMetadata{Network: "tcp", RemoteDestination: "8.8.8.8"}}
}

func TestSelectOldVergeSessions(t *testing.T) {
	before := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	types := map[string]string{"server": "Trojan", "renamed": "Direct", "group": "Selector"}
	peers := map[netip.Addr]bool{netip.MustParseAddr("8.8.8.8"): true}
	conns := []proxy.MihomoConnection{oldSession("eligible")}
	for name, change := range map[string]func(*proxy.MihomoConnection){
		"direct":            func(c *proxy.MihomoConnection) { c.Chains = []string{"renamed", "group"} },
		"group":             func(c *proxy.MihomoConnection) { c.Chains = []string{"group"} },
		"none":              func(c *proxy.MihomoConnection) { c.Chains = nil },
		"udp":               func(c *proxy.MihomoConnection) { c.Metadata.Network = "udp" },
		"unknown":           func(c *proxy.MihomoConnection) { c.Chains = []string{"mystery"} },
		"new":               func(c *proxy.MihomoConnection) { c.Start = before.Format(time.RFC3339Nano) },
		"missing timestamp": func(c *proxy.MihomoConnection) { c.Start = "" },
		"other": func(c *proxy.MihomoConnection) {
			c.Metadata.RemoteDestination = "1.1.1.1"
			c.Metadata.SourceIP = "8.8.8.8"
		},
	} {
		c := oldSession(name)
		change(&c)
		conns = append(conns, c)
	}
	got := selectOldSessions(conns, types, peers, before)
	if len(got) != 1 || got["eligible"].ID != "eligible" {
		t.Fatal(got)
	}
}

type testVerge struct {
	live  []proxy.MihomoConnection
	calls [][]string
}

func (v *testVerge) Connections(context.Context) (proxy.MihomoConnectionsSnapshot, error) {
	return proxy.MihomoConnectionsSnapshot{Connections: v.live}, nil
}
func (v *testVerge) CloseAndVerify(_ context.Context, ids []string) proxy.MihomoCloseReport {
	v.calls = append(v.calls, ids)
	return proxy.MihomoCloseReport{Verified: true, Closed: len(ids)}
}

func TestSwitchOnlyRetiresUnchangedOldIDs(t *testing.T) {
	a := uplink{"en0", 1, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1")}
	b := uplink{"en9", 2, netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.1")}
	hotspot := b
	hotspot.device, hotspot.index = a.device, a.index
	sameIP := b
	sameIP.source = a.source
	healthy := client.Status{State: "healthy", Verify: &client.Verification{PFEnabled: true}}
	for _, tc := range []struct {
		name     string
		sequence []uplink
		guard    client.Status
		skip     string
		captures int
	}{
		{"wired after DHCP gap", []uplink{a, a, {}, b, b, b}, healthy, "", 1},
		{"hotspot on same interface", []uplink{a, hotspot}, healthy, "", 1},
		{"reversal then another switch", []uplink{a, b, a, hotspot}, healthy, "", 2},
		{"reversed before delete", []uplink{a, b, b, a}, healthy, "changed", 1},
		{"same address", []uplink{a, sameIP}, healthy, "ambiguous", 1},
		{"restricted TCP table", []uplink{a, b}, healthy, "tcp", 1},
		{"pause", []uplink{a, b}, client.Status{State: "healthy", CanResume: true, Verify: healthy.Verify}, "guard", 1},
		{"trial", []uplink{a, b}, client.Status{State: "healthy", ExternalTrial: true, Verify: healthy.Verify}, "guard", 1},
		{"no verification", []uplink{a, b}, client.Status{State: "healthy"}, "guard", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			v := &testVerge{live: []proxy.MihomoConnection{oldSession("idle"), oldSession("active"), oldSession("changed"), oldSession("new")}}
			v.live[1].Download++
			v.live[2].Chains = []string{"different"}
			reads, captures := 0, 0
			w := reconnectWatcher{
				read: func() uplink { reads++; return tc.sequence[min(reads-1, len(tc.sequence)-1)] },
				status: func(context.Context) (client.Status, error) {
					if reads < 3 {
						t.Fatal("guard checked before the route settled")
					}
					return tc.guard, nil
				},
				capture: func(_ context.Context, src netip.Addr, _ time.Time) sessionSnapshot {
					if src != a.source {
						t.Fatal("lost old source")
					}
					captures++
					s := sessionSnapshot{core: v, old: map[string]proxy.MihomoConnection{"idle": oldSession("idle"), "changed": oldSession("changed"), "active": oldSession("active"), "gone": oldSession("gone")}}
					if tc.skip == "tcp" {
						s.skipped = "tcp"
					}
					return s
				},
			}
			// Give the confirmation and final check their own fresh sample.
			n := len(tc.sequence) - 1
			if tc.skip == "changed" {
				n = 1
			}
			events := make(chan struct{}, n)
			for range n {
				events <- struct{}{}
			}
			var got client.ReconnectReport
			w.run(ctx, events, func(r client.ReconnectReport) { got = r; cancel() })
			if captures != tc.captures || got.Skipped != tc.skip || got.Elapsed < confirmAfter {
				t.Fatal(captures, got)
			}
			if tc.skip != "" {
				if len(v.calls) > 0 {
					t.Fatal(v.calls)
				}
			} else if len(v.calls) != 1 || !slices.Equal(v.calls[0], []string{"idle"}) || got.Closed != 1 {
				t.Fatal(v.calls, got)
			}
		})
	}
}
