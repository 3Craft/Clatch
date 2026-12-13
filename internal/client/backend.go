// Package client owns desktop interactions independently of windows and widgets.
// Only the process entry point selects a concrete host adapter.
package client

import (
	"context"
	"errors"
	"time"

	"clatch-gateway/internal/winguard"
)

var (
	ErrReaderUnavailable = errors.New("Clatch read-only service unavailable")
	ErrReaderQuery       = errors.New("Clatch read-only query failed")
	ErrVerifyPermission  = errors.New("administrator access required to verify protection")
	ErrCancelled         = errors.New("authorization cancelled")
	ErrTouchID           = errors.New("Touch ID authorization cancelled or unavailable")
	ErrGeoIPChanged      = errors.New("GeoIP selection changed")
	ErrSaved             = errors.New("draft saved but protection could not be applied")
)

type Preferences struct {
	Language string // system, zh, en
	Minutes  int
	Chinese  bool // system preference, independent of the override
}

type Settings interface {
	Preferences() Preferences
	SetLanguage(language string) error
	SetMinutes(minutes int) error
}

type Status struct {
	State, Summary   string
	WatchService     string
	Issues, Warnings []string
	Verify           *Verification
	CanResume        bool
	ExpiresAt        string
}

type Verification struct {
	PFEnabled        bool
	TUNDevices       []string
	ExpectedNetworks int
}

type Whitelist struct {
	Networks         []string
	GeoIPCodes       []string
	GeoIPPreset      string
	GeoIPSHA256      string
	GeoIPStateSHA256 string
	Applied          bool
	AlreadyCovered   []string
}

// Older readers and local imports have no preset hint. The confirmation
// always names the actual built-in source before a network request.
func (w Whitelist) UpdatePreset() string {
	if w.GeoIPPreset == "loyalsoldier" {
		return "loyalsoldier"
	}
	return "v2fly"
}

type GeoIPSelection struct {
	Preset, StateSHA256 string
}

type GeoIPResult struct {
	Applied        bool
	Added, Removed int
}

// Mac performs authorized, immediate changes through the CLI.
type Mac interface {
	Settings
	Status(context.Context) (Status, error)
	SetWatchService(context.Context, bool) (Status, error)
	Pause(context.Context, time.Duration) (Status, error)
	Resume(context.Context) (Status, error)
	List(context.Context) (Whitelist, error)
	Add(context.Context, string) (Whitelist, error)
	Remove(context.Context, string) (Whitelist, error)
	UpdateGeoIP(ctx context.Context, selection GeoIPSelection, onApply func()) (GeoIPResult, error)
}

// WindowsDraft keeps editable rows apart from the immutable managed snapshot.
// Text may be invalid during bulk edits. Only a validated plan may be saved.
type WindowsDraft struct {
	Text              string
	GeoIPCN           []string
	ExcludedInterface *winguard.InterfaceIdentity
}

// Windows keeps the local settings draft separate from the persistent filters.
// TimedPause must run until the session is closed, including retries.
type Windows interface {
	Settings
	LoadEntries() (draft WindowsDraft, source string, err error)
	DownloadGeoIPCN(context.Context, []string) ([]string, error)
	PreviewEntries(WindowsDraft) (winguard.Report, error)
	SaveEntries(WindowsDraft) error
	ConfigPath() (string, error)
	ApplyEntries(context.Context, WindowsDraft) (winguard.Report, error)
	VerifyEntries(context.Context, WindowsDraft) (winguard.Report, error)
	RemoveGuard(context.Context) (winguard.Report, error)
	IsElevated() bool
	RestartElevated() error
	TimedPause(context.Context, WindowsDraft, time.Duration, func(time.Time), func(error)) error
}
