//go:build windows && (amd64 || arm64)

package winguard

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWFPDWORDStatus(t *testing.T) {
	for _, result := range []uintptr{0x80320007, 0xffffffff80320007} {
		err := wfpError("FwpmSubLayerGetByKey0", result)
		if !errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
			t.Errorf("missing sublayer (%#x): %v", result, err)
		}
	}
	if err := wfpError("FwpmTransactionBegin0", 5); !errors.Is(err, os.ErrPermission) {
		t.Errorf("access denied: %v", err)
	}
	if err := wfpError("FwpmTransactionBegin0", 0); err != nil {
		t.Errorf("success: %v", err)
	}
}

func TestWFPLayout(t *testing.T) {
	var f filter
	if unsafe.Sizeof(f) != 200 || unsafe.Offsetof(f.id) != 176 || unsafe.Offsetof(f.conditions) != 120 || unsafe.Sizeof(sublayer{}) != 72 || unsafe.Sizeof(condition{}) != 40 {
		t.Fatalf("unexpected FWPM ABI: filter size=%d ID=%d conditions=%d sublayer=%d condition=%d", unsafe.Sizeof(f), unsafe.Offsetof(f.id), unsafe.Offsetof(f.conditions), unsafe.Sizeof(sublayer{}), unsafe.Sizeof(condition{}))
	}
}

func TestSublayerValidation(t *testing.T) {
	name, err := windows.UTF16PtrFromString(sublayerName)
	if err != nil {
		t.Fatal(err)
	}
	layer := sublayer{key: guardKey, display: displayData{name: name}, flags: persistent}
	for _, weight := range []uint16{0xffff, 0xfffe} {
		layer.weight = weight
		if err := validateSublayer(&layer); err != nil {
			t.Errorf("valid weight %#x: %v", weight, err)
		}
	}

	// The observed weight adjustment must not mask drift in any other field.
	layer.weight = 0xfffe
	for name, change := range map[string]func(*sublayer){
		"lower weight":  func(s *sublayer) { s.weight = 0xfffd },
		"zero weight":   func(s *sublayer) { s.weight = 0 },
		"foreign key":   func(s *sublayer) { s.key = guid{} },
		"missing name":  func(s *sublayer) { s.display.name = nil },
		"with provider": func(s *sublayer) { s.provider = &guardKey },
		"nonpersistent": func(s *sublayer) { s.flags = 0 },
		"unknown flags": func(s *sublayer) { s.flags |= 2 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := layer
			change(&changed)
			if err := validateSublayer(&changed); err == nil {
				t.Error("accepted mismatched sublayer")
			}
		})
	}
}

func TestFilterInspection(t *testing.T) {
	expected := []interval{{4, 17}, {42, 42}}
	for _, i := range []uint32{0, 1, 2} {
		var region *interval
		if i > 0 {
			region = &expected[i-1]
		}
		err := withFilter(i, region, nil, func(f *filter) error {
			if !matches(f, expected) {
				t.Fatal("fresh filter differs from plan")
			}
			for name, modify := range map[string]func(*filter){
				"disabled":        func(f *filter) { f.flags |= disabled },
				"nonpersistent":   func(f *filter) { f.flags = 0 },
				"action":          func(f *filter) { f.action.kind = 0x1002 },
				"sublayer":        func(f *filter) { f.sublayer = guid{} },
				"layer":           func(f *filter) { f.layer = guid{} },
				"condition":       func(f *filter) { f.conditions = nil },
				"extra condition": func(f *filter) { f.count = 2 },
			} {
				copy := *f
				modify(&copy)
				if matches(&copy, expected) {
					t.Errorf("accepted %s drift", name)
				}
			}
			if i == 1 && matches(f, []interval{{4, 18}}) {
				t.Error("accepted changed range")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestInterfaceScopedFilterInspection(t *testing.T) {
	identity := &InterfaceIdentity{Index: 37, LUID: 123456789}
	want := []interval{{4, 17}}
	if err := withFilter(1, &want[0], identity, func(f *filter) error {
		if !matches(f, want, identity) {
			t.Fatal("fresh interface-scoped filter differs from plan")
		}
		if matches(f, want, &InterfaceIdentity{Index: 38, LUID: identity.LUID}) {
			t.Fatal("accepted changed interface index")
		}
		if matches(f, want, &InterfaceIdentity{Index: identity.Index, LUID: identity.LUID + 1}) {
			t.Fatal("accepted changed interface LUID")
		}
		copy := *f
		copy.count = 1
		if matches(&copy, want, identity) {
			t.Fatal("accepted missing interface conditions")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Opt-in on an elevated Windows test runner. WFP stages every change under
// a write transaction that exits via the sentinel error, including on failure.
// No filter is ever committed and the outbound policy never becomes active.
func TestWFPAbortedTransaction(t *testing.T) {
	if os.Getenv("CLATCH_TEST_WFP_TRANSACTION") != "1" {
		t.Skip("set CLATCH_TEST_WFP_TRANSACTION=1 to exercise BFE")
	}
	// Exercise the production transaction under private test keys. An existing
	// Clatch installation on the runner must never be staged for replacement.
	testLayer, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	testNamespace, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	savedLayer, savedNamespace := guardKey, filterNamespace
	guardKey, filterNamespace = testLayer, testNamespace
	t.Cleanup(func() { guardKey, filterNamespace = savedLayer, savedNamespace })
	ctx := context.Background()
	_, blocked, err := plan(Config{DirectCIDRs: []string{"192.0.2.0/24", "0.0.0.0/32", "0.0.0.2/32"}})
	if err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("test transaction complete")
	err = transaction(ctx, false, func(engine uintptr) error {
		if err := stageFilters(ctx, engine, blocked); err != nil {
			return err
		}
		if err := verifyFilters(ctx, engine, blocked); err != nil {
			return err
		}
		if err := clearFilters(ctx, engine); err != nil {
			return err
		}
		if err := verifyFilters(ctx, engine, blocked); err == nil {
			return errors.New("removed filters still verified")
		}
		if err := stageFilters(ctx, engine, blocked); err != nil {
			return err
		}
		if err := stagePauseFilters(engine); err != nil {
			return err
		}
		if err := verifyFilters(ctx, engine, blocked); err == nil {
			return errors.New("paused sublayer reported fully active")
		}
		if err := clearFilters(ctx, engine); err == nil {
			return errors.New("another policy edit could remove an ongoing pause")
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
}
