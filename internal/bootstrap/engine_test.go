package bootstrap

import (
	"errors"
	"runtime"
	"testing"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/policy"
)

// Driver selection must not require a config, privileges or live kernel state.
func TestHostDriverRegistration(t *testing.T) {
	e := NewEngine()
	for _, tc := range []struct {
		mode policy.Mode
		goos string
	}{
		{policy.ModeSingleArm, "linux"},
		{policy.ModeRouted, "linux"},
		{policy.ModeMacOS, "darwin"},
	} {
		driver, err := e.Driver("status", tc.mode)
		if runtime.GOOS != tc.goos {
			var unsupported engine.ErrUnsupportedPlatform
			if driver != nil || !errors.As(err, &unsupported) {
				t.Errorf("%s: want unsupported platform, got driver=%T err=%v", tc.mode, driver, err)
			}
			continue
		}
		if err != nil || driver == nil || driver.Mode() != tc.mode {
			t.Errorf("%s: missing or incorrect host driver: %T, err=%v", tc.mode, driver, err)
		}
	}
}
