package macos

import (
	"context"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestNetworkChangesAcrossUplinks(t *testing.T) {
	for ty, want := range map[byte]bool{
		unix.RTM_GET: false, unix.RTM_NEWADDR: true, unix.RTM_DELADDR: true,
		unix.RTM_IFINFO: true, unix.RTM_IFINFO2: true,
	} {
		if routeWake([]byte{4, 0, unix.RTM_VERSION, ty}) != want {
			t.Fatal(ty)
		}
	}
	for _, ty := range []int{unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE} {
		for _, tc := range []struct {
			index, flags int
			want         bool
		}{
			{1, 0, true}, {9, unix.RTF_IFSCOPE, true},
			{9, unix.RTF_IFSCOPE | unix.RTF_HOST | unix.RTF_STATIC, true},
			{1, unix.RTF_HOST | unix.RTF_LLINFO, false}, {9, unix.RTF_WASCLONED, false},
		} {
			r := route.RouteMessage{Type: ty, Index: tc.index, Flags: unix.RTF_GATEWAY | unix.RTF_UP | tc.flags,
				Addrs: []route.Addr{&route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{10, 0, 0, 1}}, &route.Inet4Addr{}},
			}
			b, err := r.Marshal()
			if err != nil || routeWake(b) != tc.want {
				t.Fatal(ty, tc, err)
			}
		}
	}
}

func TestNetworkChangeSubscriptionStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	events := NewDriver().NetworkChanges(ctx)
	cancel()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("route listener did not stop")
		}
	}
}
