//go:build windows && (amd64 || arm64)

package winguard

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows deletes dynamic filters when their RPC session ends, including on
// process exit. The permanent block filters remain installed throughout.
type dynamicSession struct {
	key                 guid
	display             displayData
	flags, timeout, pid uint32
	sid, user           uintptr
	kernel              int32
}

// TimedPause temporarily yields Clatch's verified sublayer. Other sublayers
// still classify normally: the temporary permits never clear action rights.
func TimedPause(ctx context.Context, cfg Config, duration time.Duration, started func(time.Time), closingError func(error)) error {
	if duration <= 0 {
		return fmt.Errorf("pause duration must be positive")
	}
	_, blocks, err := plan(cfg)
	if err != nil {
		return err
	}
	if cfg.ExcludedInterface != nil {
		if err := CurrentInterface(*cfg.ExcludedInterface); err != nil {
			return err
		}
	}
	session := dynamicSession{flags: 1, timeout: 5000}
	var engine uintptr
	if err := call(engineOpen, 0, 10, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine))); err != nil {
		return err
	}
	defer func() {
		if engine != 0 {
			engineClose.Call(engine)
		}
	}()
	if err := call(begin, engine, 0); err != nil {
		return err
	}
	if err := verifyFilters(ctx, engine, blocks, cfg.ExcludedInterface); err != nil {
		return err
	}
	if err := stagePauseFilters(engine); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := call(commit, engine); err != nil {
		return err
	}
	deadline := time.Now().Round(0).Add(duration)
	started(deadline)
	// Recheck wall time after sleep as well as observing an early resume.
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
wait:
	for time.Now().Round(0).Before(deadline) {
		select {
		case <-ctx.Done():
			break wait
		case <-tick.C:
		}
	}
	var warned bool
	for {
		if err := call(engineClose, engine); err != nil {
			if !warned {
				closingError(err)
				warned = true
			}
			time.Sleep(time.Second)
			continue
		}
		engine = 0
		return nil
	}
}

func stagePauseFilters(engine uintptr) error {
	name, _ := windows.UTF16PtrFromString("Clatch timed pause")
	for i, layer := range []guid{layer4, layer6} {
		key := guardKey
		key.Data2 += uint16(i + 1)
		// FWP_UINT8 range 15 sorts above all of our FWP_EMPTY block filters.
		f := filter{key: key, display: displayData{name: name}, sublayer: guardKey, layer: layer,
			weight: value{kind: 1, bits: 15}, action: action{kind: 0x1002}}
		if err := call(addFilter, engine, uintptr(unsafe.Pointer(&f)), 0, 0); err != nil {
			return err
		}
	}
	return nil
}
