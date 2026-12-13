//go:build windows && (amd64 || arm64)

package winguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestEventLayout(t *testing.T) {
	var e netEvent
	if unsafe.Sizeof(e) != 120 || unsafe.Offsetof(e.local) != 20 || unsafe.Offsetof(e.remotePort) != 54 ||
		unsafe.Offsetof(e.app) != 64 || unsafe.Offsetof(e.kind) != 104 || unsafe.Offsetof(e.filterID) != 112 ||
		unsafe.Sizeof(eventSubscription{}) != 32 {
		t.Fatal("unexpected FWPM_NET_EVENT2 or FWPM_NET_EVENT_SUBSCRIPTION0 layout")
	}
}

func TestDropSubscriptionFiltersAndProjection(t *testing.T) {
	s := &dropStream{filters: make(map[uint64]guid), pending: make(chan Drop, 1)}
	if err := withFilter(1, &interval{5, 16}, nil, func(f *filter) error {
		f.id = 1<<38 + 1
		for _, change := range []func(*filter){
			func(f *filter) { f.sublayer = guid{} },
			func(f *filter) { f.key = guid{} },
			func(f *filter) { f.action.kind = 0x1002 },
			func(f *filter) { f.layer = layer6 },
			func(f *filter) { f.flags |= disabled },
		} {
			foreign := *f
			change(&foreign)
			if s.addFilter(&foreign) == nil || len(s.filters) != 0 {
				t.Fatal("accepted a non-Clatch block")
			}
		}
		return s.addFilter(f)
	}); err != nil {
		t.Fatal(err)
	}
	id := uint64(1<<38 + 1)
	at := time.Now().Truncate(time.Microsecond)
	app, _ := windows.UTF16FromString(`\device\harddiskvolume1\private\client.exe`)
	event := netEvent{
		at: windows.NsecToFiletime(at.UnixNano()), filterID: &id, kind: classifyDrop,
		flags: hasVersion | hasLocal | hasRemote | hasProtocol | hasLocalPort | hasRemotePort | hasAppID,
		local: [16]byte{22, 1, 168, 192}, remote: [16]byte{12, 2, 0, 192},
		localPort: 53174, remotePort: 443, protocol: 6,
		app: blob{size: uint32(len(app) * 2), data: (*byte)(unsafe.Pointer(&app[0]))},
	}
	for _, change := range []func(*netEvent){
		func(e *netEvent) { e.kind = 6 },
		func(e *netEvent) { e.filterID = nil },
		func(e *netEvent) { e.filterID = new(uint64) },
		func(e *netEvent) { e.flags &^= hasRemote },
		func(e *netEvent) { e.version = 1 },
	} {
		other := event
		change(&other)
		s.receive(&other)
	}
	if len(s.pending) > 0 {
		t.Fatal("received a foreign or incomplete event")
	}
	key := subscriptionID.Add(1)
	subscriptions.Store(key, s)
	deliverEvent(key, &event)
	deliverEvent(key, &event)
	subscriptions.Delete(key)
	deliverEvent(key, &event)
	if len(s.pending) != 1 || s.missed.Load() != 1 {
		t.Fatal("unbounded or stale callback")
	}
	got := <-s.pending
	if got.FilterID != id || !got.At.Equal(at) || got.App != "client.exe" || got.Protocol != "TCP" ||
		got.Source.String() != "192.168.1.22:53174" || got.Target.String() != "192.0.2.12:443" {
		t.Fatal(got)
	}
	id++
	s.filters[id] = layer6
	event.version = 1
	event.remote = netip.MustParseAddr("2001:db8::33").As16()
	event.flags = hasVersion | hasRemote | hasProtocol
	event.protocol = 58
	s.receive(&event)
	if len(s.pending) != 1 {
		t.Fatal("missing IPv6 drop")
	}
	got = <-s.pending
	if got.Source.IsValid() || got.Target.String() != "[2001:db8::33]:0" || got.Protocol != "ICMPv6" || got.App != "" {
		t.Fatal(got)
	}
}

// Native read-only smoke test. The empty filter map discards every event,
// including on a host with unrelated network traffic. No policy is installed.
func TestReadOnlyWFPSubscription(t *testing.T) {
	if os.Getenv("CLATCH_TEST_WFP_SUBSCRIPTION") != "1" {
		t.Skip("set CLATCH_TEST_WFP_SUBSCRIPTION=1 for an elevated read-only check")
	}
	var engine uintptr
	if err := call(engineOpen, 0, 10, 0, 0, uintptr(unsafe.Pointer(&engine))); err != nil {
		t.Fatal(err)
	}
	defer engineClose.Call(engine)
	if err := checkCollection(engine); err != nil {
		t.Fatal(err)
	}
	s := &dropStream{pending: make(chan Drop, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	connected := false
	err := s.listen(ctx, engine, func(d []Drop, missed uint32) error {
		connected = true
		cancel()
		return nil
	})
	if !connected || !errors.Is(err, context.Canceled) {
		t.Fatal("subscription did not attach and close", err)
	}
}
