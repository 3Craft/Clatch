//go:build unix

package system

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWithLockSerializesConcurrentCallers(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "nested", "guard.lock")

	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := WithLock(lockPath, func() error {
				cur := active.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				active.Add(-1)
				return nil
			})
			if err != nil {
				t.Errorf("WithLock failed: %v", err)
			}
		}()
	}
	wg.Wait()

	if maxActive.Load() != 1 {
		t.Fatalf("expected exclusive lock (maxActive=1), observed maxActive=%d", maxActive.Load())
	}

	sentinel := errors.New("boom")
	if err := WithLock(lockPath, func() error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error propagation, got: %v", err)
	}
}
