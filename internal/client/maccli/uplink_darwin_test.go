package maccli

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/proxy"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestDefaultGatewayAndRouteNotifications(t *testing.T) {
	base := route.RouteMessage{Index: 14, Flags: unix.RTF_GATEWAY | unix.RTF_UP, Err: unix.EPERM, Addrs: []route.Addr{
		&route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{10, 0, 0, 1}}, &route.Inet4Addr{},
	}}
	scoped, split := base, base
	scoped.Flags |= unix.RTF_IFSCOPE
	split.Addrs = []route.Addr{base.Addrs[0], base.Addrs[1], &route.Inet4Addr{IP: [4]byte{128}}}
	if i, g := defaultGateway([]route.Message{&scoped, &split, &base}); i != 14 || g.String() != "10.0.0.1" {
		t.Fatal(i, g)
	}
	if i, _ := defaultGateway([]route.Message{&base, &base}); i != 0 {
		t.Fatal("ambiguous route accepted")
	}
	for ty, want := range map[byte]bool{unix.RTM_GET: false, unix.RTM_NEWADDR: true, unix.RTM_DELADDR: true, unix.RTM_IFINFO: true} {
		if routeWake([]byte{4, 0, unix.RTM_VERSION, ty}) != want {
			t.Fatal(ty)
		}
	}
	for _, ty := range []int{unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE} {
		for _, host := range []bool{true, false} {
			r := base
			r.Type = ty
			if host {
				r.Flags |= unix.RTF_HOST
			}
			b, err := r.Marshal()
			if err != nil || routeWake(b) == host {
				t.Fatal(ty, host, err)
			}
		}
	}
}

// Provide only the read capability to the live check. The simulated transition
// cannot call the controller's real CloseAndVerify method.
type readOnlyCore struct {
	read func(context.Context) (proxy.MihomoConnectionsSnapshot, error)
}

func (c readOnlyCore) Connections(ctx context.Context) (proxy.MihomoConnectionsSnapshot, error) {
	return c.read(ctx)
}

func (readOnlyCore) CloseAndVerify(_ context.Context, ids []string) proxy.MihomoCloseReport {
	return proxy.MihomoCloseReport{Requested: len(ids), Verified: true}
}

// Optional compatibility check. Read the installed controller and guard,
// inject a different link in memory, stop at candidate selection.
func TestReadOnlyVergeUplink(t *testing.T) {
	if os.Getenv("CLATCH_TEST_VERGE_READONLY") != "1" {
		t.Skip("requires a running Clash Verge and the Clatch reader")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	events := routeEvents(ctx)
	start := time.Now()
	link := currentUplink()
	if link.device == "" {
		t.Fatal("no unambiguous physical IPv4 uplink")
	}
	t.Log("physical default", link.device, time.Since(start))
	select {
	case _, ok := <-events:
		if !ok {
			t.Fatal("route monitor unavailable")
		}
	case <-time.After(30 * time.Millisecond):
	}
	h := New()
	reads := 0
	w := reconnectWatcher{
		read: func() uplink {
			reads++
			if reads == 1 {
				return link
			}
			return uplink{"en99", 99, netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")}
		},
		capture: func(ctx context.Context, old netip.Addr, at time.Time) sessionSnapshot {
			start := time.Now()
			s := h.captureVerge(ctx, old, at)
			if s.skipped == "tcp" {
				t.Fatal("macOS did not provide a usable TCP table, cleanup unavailable")
			}
			if s.core == nil {
				t.Fatal("could not correlate kernel and controller records")
			}
			t.Log("snapshot", time.Since(start), "matching old TCP sessions", len(s.old))
			s.core = readOnlyCore{s.core.Connections}
			return s
		},
		status: h.Status,
	}
	trigger := make(chan struct{}, 1)
	trigger <- struct{}{}
	var out client.ReconnectReport
	w.run(ctx, trigger, func(r client.ReconnectReport) { out = r; cancel() })
	if out.When.IsZero() || out.Skipped != "" || out.Closed != 0 {
		t.Fatalf("dry run incomplete: %+v", out)
	}
	t.Log("simulated switch to selection", out.Elapsed, "idle candidates", out.Candidates, "no writes")
	timeout := time.After(time.Second)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("route monitor did not stop")
		}
	}
}
