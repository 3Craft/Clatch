//go:build windows && (amd64 || arm64)

package winguard

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 64-bit FWPM_NET_EVENT_SUBSCRIPTION0 and FWPM_NET_EVENT2, including
// FWPM_NET_EVENT_HEADER2. For CLASSIFY_DROP only the first UINT64 of the
// union's FWPM_NET_EVENT_CLASSIFY_DROP2 pointer is needed (filterId).
type eventSubscription struct {
	template uintptr
	flags    uint32
	key      guid
}

type netEvent struct {
	at             windows.Filetime
	flags, version uint32
	protocol       byte
	_              [3]byte
	local, remote  [16]byte
	localPort      uint16
	remotePort     uint16
	scope          uint32
	app            blob
	user           uintptr
	family         uint32
	packageSID     uintptr
	kind           uint32
	filterID       *uint64
}

const (
	classifyDrop = 3
	// FWPM_NET_EVENT_FLAG_* members in fwpmtypes.h.
	hasProtocol   = 0x01
	hasLocal      = 0x02
	hasRemote     = 0x04
	hasLocalPort  = 0x08
	hasRemotePort = 0x10
	hasAppID      = 0x20
	hasVersion    = 0x100
)

var (
	subscribeEvents   = dll.NewProc("FwpmNetEventSubscribe1")
	unsubscribeEvents = dll.NewProc("FwpmNetEventUnsubscribe0")
	getEngineOption   = dll.NewProc("FwpmEngineGetOption0")
	getFilterByKey    = dll.NewProc("FwpmFilterGetByKey0")
	eventCallback     = windows.NewCallback(deliverEvent)
	subscriptionID    atomic.Uintptr
	subscriptions     sync.Map // opaque context ID -> *dropStream
	ErrEventsDisabled = errors.New("WFP network event collection is disabled")
	ErrFiltersChanged = errors.New("Clatch filters changed during logging")
)

// Drop contains no path, SID, payload or reference to WFP-owned memory.
type Drop struct {
	At             time.Time
	Source, Target netip.AddrPort
	Protocol, App  string
	FilterID       uint64
}

type dropStream struct {
	// An immutable snapshot of runtime IDs for Clatch outbound blocks.
	filters map[uint64]guid
	pending chan Drop
	missed  atomic.Uint32
}

func (s *dropStream) addFilter(f *filter) error {
	if f.sublayer != guardKey || f.key != keyAt(f.key.Data1) || f.id == 0 ||
		f.action.kind != block || f.flags&(persistent|disabled) != persistent ||
		(f.layer != layer4 && f.layer != layer6) || (f.key.Data1 == 0) != (f.layer == layer6) ||
		(f.count != 1 && f.count != 3) || f.conditions == nil || f.conditions.field != remoteAddress ||
		windows.UTF16PtrToString(f.display.name) != filterName {
		return ErrFiltersChanged
	}
	if f.count == 3 {
		conditions := unsafe.Slice(f.conditions, 3)
		if conditions[1].field != interfaceIndex || conditions[1].match != matchNotEqual ||
			conditions[1].value.kind != interfaceIndexType || conditions[2].field != localInterface ||
			conditions[2].match != matchNotEqual || conditions[2].value.kind != interfaceLUIDType {
			return ErrFiltersChanged
		}
	}
	s.filters[f.id] = f.layer
	return nil
}

func eventAddress(addr [16]byte, v6 bool) netip.Addr {
	if v6 {
		return netip.AddrFrom16(addr)
	}
	// The IPv4 union arm is a host-order UINT32 on both Windows targets.
	return netip.AddrFrom4([4]byte{addr[3], addr[2], addr[1], addr[0]})
}

func (s *dropStream) receive(e *netEvent) {
	if e == nil || e.kind != classifyDrop || e.filterID == nil ||
		e.flags&(hasVersion|hasRemote) != hasVersion|hasRemote {
		return
	}
	layer, known := s.filters[*e.filterID]
	if !known || e.version > 1 || (e.version == 1) != (layer == layer6) {
		return
	}
	d := Drop{At: time.Unix(0, e.at.Nanoseconds()), FilterID: *e.filterID, Protocol: "—"}
	var src, dst uint16
	if e.flags&hasProtocol != 0 {
		switch e.protocol {
		case 6, 17:
			d.Protocol = "TCP"
			if e.protocol == 17 {
				d.Protocol = "UDP"
			}
			if e.flags&hasLocalPort != 0 {
				src = e.localPort
			}
			if e.flags&hasRemotePort != 0 {
				dst = e.remotePort
			}
		case 1:
			d.Protocol = "ICMP"
		case 58:
			d.Protocol = "ICMPv6"
		default:
			d.Protocol = "IP " + strconv.Itoa(int(e.protocol))
		}
	}
	d.Target = netip.AddrPortFrom(eventAddress(e.remote, e.version == 1), dst)
	if e.flags&hasLocal != 0 {
		d.Source = netip.AddrPortFrom(eventAddress(e.local, e.version == 1), src)
	}
	if e.flags&hasAppID != 0 && e.app.data != nil && e.app.size > 0 && e.app.size <= 65536 && e.app.size%2 == 0 {
		path := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(e.app.data)), e.app.size/2))
		if path != "" {
			d.App = strings.Clone(filepath.Base(path))
		}
	}
	// WFP owns the callback thread. Never wait on the renderer or do RPC here.
	select {
	case s.pending <- d:
	default:
		s.missed.Add(1)
	}
}

func deliverEvent(id uintptr, event *netEvent) uintptr {
	if value, ok := subscriptions.Load(id); ok {
		value.(*dropStream).receive(event)
	}
	return 0
}

func checkCollection(engine uintptr) error {
	var option *value
	// FWPM_ENGINE_COLLECT_NET_EVENTS. Do not change a system-wide setting.
	if err := call(getEngineOption, engine, 0, uintptr(unsafe.Pointer(&option))); err != nil {
		return err
	}
	defer freeMemory.Call(uintptr(unsafe.Pointer(&option)))
	if option == nil || option.kind != uint32Type || uint32(option.bits) == 0 {
		return ErrEventsDisabled
	}
	return nil
}

// Every Clatch replacement also replaces the IPv6 filter. Check this one
// runtime ID instead of polling the entire system filter table.
func (s *dropStream) check(engine uintptr) error {
	if err := checkCollection(engine); err != nil {
		return err
	}
	key := keyAt(0)
	var f *filter
	if err := call(getFilterByKey, engine, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&f))); err != nil {
		return ErrFiltersChanged
	}
	defer freeMemory.Call(uintptr(unsafe.Pointer(&f)))
	if f == nil || s.filters[f.id] != layer6 {
		return ErrFiltersChanged
	}
	return nil
}

// StreamDrops subscribes only while the block log is open. The initial
// empty delivery acknowledges attachment, never a verification of policy.
func StreamDrops(ctx context.Context, emit func([]Drop, uint32) error) error {
	s := &dropStream{filters: make(map[uint64]guid), pending: make(chan Drop, 256)}
	if err := transaction(ctx, true, func(engine uintptr) error {
		found, err := existingSublayer(engine)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotInstalled
		}
		return visitFilters(ctx, engine, s.addFilter)
	}); err != nil {
		return err
	}
	var engine uintptr
	if err := call(engineOpen, 0, 10, 0, 0, uintptr(unsafe.Pointer(&engine))); err != nil {
		return err
	}
	defer engineClose.Call(engine)
	if err := s.check(engine); err != nil {
		return err
	}
	return s.listen(ctx, engine, emit)
}

func (s *dropStream) listen(ctx context.Context, engine uintptr, emit func([]Drop, uint32) error) error {
	id := subscriptionID.Add(1)
	subscriptions.Store(id, s)
	defer subscriptions.Delete(id)
	var sub eventSubscription
	var handle uintptr
	if err := call(subscribeEvents, engine, uintptr(unsafe.Pointer(&sub)), eventCallback, id, uintptr(unsafe.Pointer(&handle))); err != nil {
		return err
	}
	defer unsubscribeEvents.Call(engine, handle)
	if err := emit(nil, 0); err != nil {
		return err
	}
	flush := time.NewTicker(100 * time.Millisecond)
	defer flush.Stop()
	check := time.NewTicker(3 * time.Second)
	defer check.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-check.C:
			if err := s.check(engine); err != nil {
				return err
			}
		case <-flush.C:
			n := min(len(s.pending), 128)
			if n > 0 {
				batch := make([]Drop, n)
				for i := range batch {
					batch[i] = <-s.pending
				}
				if err := emit(batch, s.missed.Swap(0)); err != nil {
					return err
				}
			}
		}
	}
}
