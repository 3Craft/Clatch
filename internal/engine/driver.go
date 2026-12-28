package engine

import (
	"context"
	"fmt"
	"net/netip"

	"clatch-gateway/internal/policy"
)

// Driver implements OS- and topology-specific enforcement operations behind a unified contract.
type Driver interface {
	Mode() policy.Mode
	GuardMode() string
	Verify(ctx context.Context, cfg policy.LoadedConfig) (VerifyReport, error)
	Status(ctx context.Context, cfg policy.LoadedConfig) (StatusReport, error)
	Stats(ctx context.Context, cfg policy.LoadedConfig) (StatsReport, error)
	ExplainLive(ctx context.Context, cfg policy.LoadedConfig, addr netip.Addr) (policy.Verdict, error)
}

// ReloadDriver is implemented by drivers that support live policy reload.
type ReloadDriver interface {
	Reload(ctx context.Context, cfg policy.LoadedConfig) (policy.ReloadResult, error)
}

// UninstallDriver is implemented by drivers that support declarative dry-run / live uninstall.
type UninstallDriver interface {
	Uninstall(ctx context.Context, cfg *policy.LoadedConfig, opts UninstallOptions) (UninstallReport, error)
}

// WatchDriver is implemented by drivers that support continuous drift reconciliation.
type WatchDriver interface {
	ReconcileOnce(ctx context.Context, cfg policy.LoadedConfig, opts WatchOptions, fullVerify bool) WatchEvent
}

// NetworkChangeDriver optionally wakes the continuous watch loop. Notifications
// carry no trusted state. A closed or nil channel leaves periodic checks running.
type NetworkChangeDriver interface {
	NetworkChanges(context.Context) <-chan struct{}
}

// WatchServiceDriver reports supervision independently of active enforcement.
type WatchServiceDriver interface {
	WatchServiceStatus(ctx context.Context, cfg policy.LoadedConfig) string
}

// PauseDriver is implemented by drivers that support temporary pause and resume of guard enforcement.
type PauseDriver interface {
	Pause(ctx context.Context, cfg policy.LoadedConfig, opts PauseOptions) (PauseReport, error)
	Resume(ctx context.Context, cfg policy.LoadedConfig, opts ResumeOptions) (ResumeReport, error)
}

// Registry maps each policy.Mode to the Driver available on the current OS.
type Registry struct {
	drivers map[policy.Mode]Driver
}

// NewRegistry creates an empty driver registry.
func NewRegistry() *Registry {
	return &Registry{drivers: make(map[policy.Mode]Driver)}
}

// Register binds a driver to its topology mode.
func (r *Registry) Register(d Driver) {
	if d != nil {
		r.drivers[d.Mode()] = d
	}
}

// DriverFor returns the registered driver for mode, if available on this OS.
func (r *Registry) DriverFor(mode policy.Mode) (Driver, bool) {
	d, ok := r.drivers[mode]
	return d, ok
}

// RequiredPlatform returns the human-readable OS required for mode.
func RequiredPlatform(mode policy.Mode) string {
	if mode == policy.ModeMacOS {
		return "macOS"
	}
	return "Linux"
}

// ErrUnsupportedPlatform indicates a runtime command targets a topology unavailable on this OS.
type ErrUnsupportedPlatform struct {
	Command  string
	Required string
}

func (e ErrUnsupportedPlatform) Error() string {
	return fmt.Sprintf("command %q requires %s", e.Command, e.Required)
}
