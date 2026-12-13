//go:build windows && (amd64 || arm64)

package winguard

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// These definitions mirror the public fwpmtypes.h and fwptypes.h 64-bit ABI.
// Only BLOCK filters are installed. A gap in their union merely lets other
// WFP providers classify the packet, so existing firewall policy still applies.
type guid = windows.GUID
type displayData struct{ name, description *uint16 }
type blob struct {
	size uint32
	data *byte
}
type sublayer struct {
	key      guid
	display  displayData
	flags    uint32
	provider *guid
	data     blob
	weight   uint16
}
type value struct {
	kind uint32
	bits uintptr
}
type addressRange struct{ low, high value }
type ipv4AddressMask struct{ address, mask uint32 }

type conditionValue struct {
	kind uint32
	_    uint32
	bits uintptr
}

const (
	interfaceIndexType = 3 // FWP_UINT32
	interfaceLUIDType  = 4 // FWP_UINT64
)

type condition struct {
	field guid
	match uint32
	value conditionValue
}
type action struct {
	kind uint32
	key  guid
}
type filter struct {
	key             guid
	display         displayData
	flags           uint32
	provider        *guid
	data            blob
	layer, sublayer guid
	weight          value
	count           uint32
	conditions      *condition
	action          action
	_               [2]uint64 // FWPM_FILTER0 anonymous context union
	reserved        *guid
	id              uint64
	effectiveWeight value
}

const (
	persistent    = 1
	disabled      = 32
	block         = 0x1001 // FWP_ACTION_BLOCK
	uint32Type    = 3
	bytes16Type   = 11
	v4MaskType    = 256 // FWP_V4_ADDR_MASK
	rangeType     = 258
	matchEqual    = 0
	matchRange    = 5
	matchNotEqual = 10
	sublayerName  = "Clatch host egress"
	filterName    = "Clatch outbound block"

	requestedSublayerWeight uint16 = 0xffff
	// Some Windows hosts return 0xfffe for a sublayer added at 0xffff.
	adjustedSublayerWeight uint16 = 0xfffe
)

var (
	// Private identifiers for Clatch's objects.
	guardKey        = guid{Data1: 0xaaae7cf0, Data2: 0x1bce, Data3: 0x49ba, Data4: [8]byte{0x92, 0xa3, 0x08, 0x69, 0x4c, 0x48, 0x83, 0x62}}
	filterNamespace = guid{Data1: 0x37a27350, Data2: 0xc4b5, Data3: 0x482a, Data4: [8]byte{0xbc, 0x97, 0xa5, 0x61, 0x4b, 0xb1, 0x4a, 0xf4}}
	// FWPM_LAYER_OUTBOUND_IPPACKET_V4/V6 and FWPM_CONDITION_IP_REMOTE_ADDRESS.
	layer4         = guid{Data1: 0x1e5c9fae, Data2: 0x8a84, Data3: 0x4135, Data4: [8]byte{0xa3, 0x31, 0x95, 0x0b, 0x54, 0x22, 0x9e, 0xcd}}
	layer6         = guid{Data1: 0xa3b3ab6b, Data2: 0x3564, Data3: 0x488c, Data4: [8]byte{0x91, 0x17, 0xf3, 0x4e, 0x82, 0x14, 0x27, 0x63}}
	remoteAddress  = guid{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	interfaceIndex = guid{Data1: 0x667fd755, Data2: 0xd695, Data3: 0x434a, Data4: [8]byte{0x8a, 0xf5, 0xd3, 0x83, 0x5a, 0x12, 0x59, 0xbc}}
	localInterface = guid{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	dll            = windows.NewLazySystemDLL("fwpuclnt.dll")
	engineOpen     = dll.NewProc("FwpmEngineOpen0")
	engineClose    = dll.NewProc("FwpmEngineClose0")
	begin          = dll.NewProc("FwpmTransactionBegin0")
	commit         = dll.NewProc("FwpmTransactionCommit0")
	abort          = dll.NewProc("FwpmTransactionAbort0")
	getSublayer    = dll.NewProc("FwpmSubLayerGetByKey0")
	addSublayer    = dll.NewProc("FwpmSubLayerAdd0")
	deleteSublayer = dll.NewProc("FwpmSubLayerDeleteByKey0")
	addFilter      = dll.NewProc("FwpmFilterAdd0")
	deleteFilter   = dll.NewProc("FwpmFilterDeleteByKey0")
	createEnum     = dll.NewProc("FwpmFilterCreateEnumHandle0")
	enumFilters    = dll.NewProc("FwpmFilterEnum0")
	destroyEnum    = dll.NewProc("FwpmFilterDestroyEnumHandle0")
	freeMemory     = dll.NewProc("FwpmFreeMemory0")
)

func keyAt(i uint32) guid { key := filterNamespace; key.Data1 = i; return key }

// pointerFromBits reads the pointer arm of FWP_CONDITION_VALUE0 without
// converting an arbitrary integer directly to unsafe.Pointer. The value came
// from a WFP-owned filter and is used only during the inspection call.
func pointerFromBits(bits uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&bits))
}

//go:uintptrescapes
func call(p *windows.LazyProc, args ...uintptr) error {
	status, _, _ := p.Call(args...)
	return wfpError(p.Name, status)
}

// Fwpm* returns DWORD. Windows on ARM64 can sign-extend HRESULT-style
// failure codes in the upper half of the return register.
func wfpError(name string, result uintptr) error {
	if status := uint32(result); status != 0 {
		return fmt.Errorf("%s: %w", name, syscall.Errno(status))
	}
	return nil
}

func transaction(ctx context.Context, readonly bool, fn func(uintptr) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var engine uintptr
	// RPC_C_AUTHN_WINNT. A standard session supports persistent objects.
	if err := call(engineOpen, 0, 10, 0, 0, uintptr(unsafe.Pointer(&engine))); err != nil {
		return err
	}
	defer engineClose.Call(engine)
	var flags uintptr
	if readonly {
		flags = 1 // FWPM_TXN_READ_ONLY
	}
	if err := call(begin, engine, flags); err != nil {
		return err
	}
	defer func() {
		if engine != 0 {
			abort.Call(engine)
		}
	}()
	if err := fn(engine); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := call(commit, engine); err != nil {
		return err
	}
	engine = 0 // the transaction has closed
	return nil
}

func existingSublayer(engine uintptr) (bool, error) {
	var found *sublayer
	err := call(getSublayer, engine, uintptr(unsafe.Pointer(&guardKey)), uintptr(unsafe.Pointer(&found)))
	if errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer freeMemory.Call(uintptr(unsafe.Pointer(&found)))
	if err := validateSublayer(found); err != nil {
		return false, err
	}
	return true, nil
}

func validateSublayer(found *sublayer) error {
	name := windows.UTF16PtrToString(found.display.name)
	validWeight := found.weight == requestedSublayerWeight || found.weight == adjustedSublayerWeight
	if found.key != guardKey || found.flags != persistent || found.provider != nil || name != sublayerName || !validWeight {
		provider := "<none>"
		if found.provider != nil {
			provider = found.provider.String()
		}
		return fmt.Errorf("Clatch WFP sublayer mismatch: key=%s (want %s), name=%q (want %q), flags=%#x (want %#x), provider=%s (want <none>), weight=%#x (want %#x or %#x)", found.key.String(), guardKey.String(), name, sublayerName, found.flags, persistent, provider, found.weight, requestedSublayerWeight, adjustedSublayerWeight)
	}
	return nil
}

// Each IPv4 filter blocks one closed interval. WFP's address integers use host
// order. The separate IPv6 filter matches every destination except ::1.
// withFilter creates a block filter. When identity is supplied, the remote
// address condition is combined with two negative interface conditions so the
// selected TUN adapter is left available for Fake-IP traffic.
func withFilter(index uint32, region *interval, identity *InterfaceIdentity, fn func(*filter) error) error {
	name, _ := windows.UTF16PtrFromString(filterName)
	conditions := make([]condition, 1, 3)
	conditions[0] = condition{field: remoteAddress}
	if identity != nil {
		conditions = append(conditions,
			condition{field: interfaceIndex, match: matchNotEqual, value: conditionValue{kind: interfaceIndexType, bits: uintptr(identity.Index)}},
			condition{field: localInterface, match: matchNotEqual, value: conditionValue{kind: interfaceLUIDType, bits: uintptr(identity.LUID)}},
		)
	}
	f := filter{key: keyAt(index), display: displayData{name: name}, flags: persistent, sublayer: guardKey, count: uint32(len(conditions)), action: action{kind: block}, conditions: &conditions[0]}
	var keep any
	if region == nil {
		f.layer = layer6
		loopback := [16]byte{15: 1}
		conditions[0].match = matchNotEqual
		conditions[0].value = conditionValue{kind: bytes16Type, bits: uintptr(unsafe.Pointer(&loopback))}
		keep = &loopback
	} else {
		f.layer = layer4
		// WFP ranges require a lower and an upper endpoint. Represent a
		// one-address gap between allowed prefixes as an exact /32 match.
		if region.first == region.last {
			mask := ipv4AddressMask{region.first, 0xffffffff}
			conditions[0].match = matchEqual
			conditions[0].value = conditionValue{kind: v4MaskType, bits: uintptr(unsafe.Pointer(&mask))}
			keep = &mask
		} else {
			conditions[0].match = matchRange
			ipRange := addressRange{value{uint32Type, uintptr(region.first)}, value{uint32Type, uintptr(region.last)}}
			conditions[0].value = conditionValue{kind: rangeType, bits: uintptr(unsafe.Pointer(&ipRange))}
			keep = &ipRange
		}
	}
	err := fn(&f)
	runtime.KeepAlive(conditions)
	runtime.KeepAlive(keep)
	runtime.KeepAlive(identity)
	return err
}

func matches(f *filter, expected []interval, identities ...*InterfaceIdentity) bool {
	var identity *InterfaceIdentity
	if len(identities) > 0 {
		identity = identities[0]
	}
	i := f.key.Data1
	wantCount := uint32(1)
	if identity != nil {
		wantCount = 3
	}
	if f.key != keyAt(i) || f.sublayer != guardKey || f.action.kind != block || f.flags&(persistent|disabled) != persistent || f.count != wantCount || f.conditions == nil {
		return false
	}
	conditions := unsafe.Slice(f.conditions, int(f.count))
	c := &conditions[0]
	if c.field != remoteAddress {
		return false
	}
	if identity != nil {
		if conditions[1].field != interfaceIndex || conditions[1].match != matchNotEqual || conditions[1].value.kind != interfaceIndexType || conditions[1].value.bits == 0 || uint32(conditions[1].value.bits) != identity.Index {
			return false
		}
		if conditions[2].field != localInterface || conditions[2].match != matchNotEqual || conditions[2].value.kind != interfaceLUIDType || conditions[2].value.bits == 0 || uint64(conditions[2].value.bits) != identity.LUID {
			return false
		}
	}
	ptr := pointerFromBits(c.value.bits)
	if ptr == nil {
		return false
	}
	if i == 0 {
		return f.layer == layer6 && c.match == matchNotEqual && c.value.kind == bytes16Type && *(*[16]byte)(ptr) == [16]byte{15: 1}
	}
	if i > uint32(len(expected)) || f.layer != layer4 {
		return false
	}
	want := expected[i-1]
	if want.first == want.last {
		return c.match == matchEqual && c.value.kind == v4MaskType && *(*ipv4AddressMask)(ptr) == (ipv4AddressMask{want.first, 0xffffffff})
	}
	if c.match != matchRange || c.value.kind != rangeType {
		return false
	}
	actual := (*addressRange)(ptr)
	return actual.low.kind == uint32Type && uint32(actual.low.bits) == want.first &&
		actual.high.kind == uint32Type && uint32(actual.high.bits) == want.last
}

func visitFilters(ctx context.Context, engine uintptr, fn func(*filter) error) error {
	var iter uintptr
	if err := call(createEnum, engine, 0, uintptr(unsafe.Pointer(&iter))); err != nil {
		return err
	}
	defer destroyEnum.Call(engine, iter)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var page **filter
		var count uint32
		if err := call(enumFilters, engine, iter, 128, uintptr(unsafe.Pointer(&page)), uintptr(unsafe.Pointer(&count))); err != nil {
			return err
		}
		err := func() error {
			if page != nil {
				defer freeMemory.Call(uintptr(unsafe.Pointer(&page)))
			}
			for _, f := range unsafe.Slice(page, int(count)) {
				if f.sublayer != guardKey {
					continue
				}
				if f.key != keyAt(f.key.Data1) {
					return errors.New("foreign WFP filter in Clatch sublayer")
				}
				if err := fn(f); err != nil {
					return err
				}
			}
			return nil
		}()
		if err != nil || count < 128 {
			return err
		}
	}
}

func clearFilters(ctx context.Context, engine uintptr) error {
	var keys []guid
	if err := visitFilters(ctx, engine, func(f *filter) error { keys = append(keys, f.key); return nil }); err != nil {
		return err
	}
	for i := range keys {
		if err := call(deleteFilter, engine, uintptr(unsafe.Pointer(&keys[i]))); err != nil {
			return err
		}
	}
	return nil
}

func Apply(ctx context.Context, cfg Config) (Report, error) {
	report, blocked, err := plan(cfg)
	if err != nil {
		return Report{}, err
	}
	if cfg.ExcludedInterface != nil {
		if err := CurrentInterface(*cfg.ExcludedInterface); err != nil {
			return Report{}, err
		}
	}
	err = transaction(ctx, false, func(engine uintptr) error {
		if err := stageFilters(ctx, engine, blocked, cfg.ExcludedInterface); err != nil {
			return err
		}
		return verifyFilters(ctx, engine, blocked, cfg.ExcludedInterface)
	})
	report.Action = "apply"
	report.Active = err == nil
	return report, err
}

func Verify(ctx context.Context, cfg Config) (Report, error) {
	report, blocked, err := plan(cfg)
	if err != nil {
		return Report{}, err
	}
	if cfg.ExcludedInterface != nil {
		if err := CurrentInterface(*cfg.ExcludedInterface); err != nil {
			return Report{}, err
		}
	}
	err = transaction(ctx, true, func(engine uintptr) error { return verifyFilters(ctx, engine, blocked, cfg.ExcludedInterface) })
	report.Action = "verify"
	report.Active = err == nil
	return report, err
}

func Remove(ctx context.Context) (Report, error) {
	err := transaction(ctx, false, func(engine uintptr) error {
		found, err := existingSublayer(engine)
		if err != nil || !found {
			return err
		}
		if err := clearFilters(ctx, engine); err != nil {
			return err
		}
		return call(deleteSublayer, engine, uintptr(unsafe.Pointer(&guardKey)))
	})
	return Report{Action: "remove"}, err
}

func stageFilters(ctx context.Context, engine uintptr, blocked []interval, identities ...*InterfaceIdentity) error {
	var identity *InterfaceIdentity
	if len(identities) > 0 {
		identity = identities[0]
	}
	found, err := existingSublayer(engine)
	if err != nil {
		return err
	}
	if found {
		if err := clearFilters(ctx, engine); err != nil {
			return err
		}
	} else {
		name, _ := windows.UTF16PtrFromString(sublayerName)
		sl := sublayer{key: guardKey, display: displayData{name: name}, flags: persistent, weight: requestedSublayerWeight}
		if err := call(addSublayer, engine, uintptr(unsafe.Pointer(&sl)), 0); err != nil {
			return err
		}
	}
	add := func(f *filter) error { return call(addFilter, engine, uintptr(unsafe.Pointer(f)), 0, 0) }
	if err := withFilter(0, nil, identity, add); err != nil {
		return err
	}
	for i := range blocked {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := withFilter(uint32(i+1), &blocked[i], identity, add); err != nil {
			return err
		}
	}
	return nil
}

func verifyFilters(ctx context.Context, engine uintptr, blocked []interval, identities ...*InterfaceIdentity) error {
	var identity *InterfaceIdentity
	if len(identities) > 0 {
		identity = identities[0]
	}
	found, err := existingSublayer(engine)
	if err != nil {
		return err
	}
	if !found {
		return ErrNotInstalled
	}
	count := 0
	err = visitFilters(ctx, engine, func(f *filter) error {
		if !matches(f, blocked, identity) {
			return fmt.Errorf("unexpected or modified Clatch WFP filter %s", f.key.String())
		}
		count++
		return nil
	})
	if err != nil {
		return err
	}
	if count != len(blocked)+1 {
		return fmt.Errorf("expected %d active WFP filters, found %d", len(blocked)+1, count)
	}
	return nil
}
