//go:build windows && (amd64 || arm64)

package winguard

import (
	"context"
	"errors"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWFPLayout(t *testing.T) {
	var f filter
	if unsafe.Sizeof(f) != 200 || unsafe.Offsetof(f.id) != 176 || unsafe.Offsetof(f.conditions) != 120 || unsafe.Sizeof(sublayer{}) != 72 || unsafe.Sizeof(condition{}) != 40 {
		t.Fatalf("unexpected FWPM ABI: filter size=%d ID=%d conditions=%d sublayer=%d condition=%d", unsafe.Sizeof(f), unsafe.Offsetof(f.id), unsafe.Offsetof(f.conditions), unsafe.Sizeof(sublayer{}), unsafe.Sizeof(condition{}))
	}
}

func TestFilterInspection(t *testing.T) {
	expected := []interval{{4, 17}, {42, 42}}
	for _, i := range []uint32{0, 1, 2} {
		var region *interval
		if i > 0 {
			region = &expected[i-1]
		}
		err := withFilter(i, region, func(f *filter) error {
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
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
}
