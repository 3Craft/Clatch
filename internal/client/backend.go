// Package client owns desktop interactions independently of windows and widgets.
// Only the process entry point selects a concrete host adapter.
package client

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/winguard"
)

var (
	ErrAppliedUnverified = errors.New("whitelist applied but verification failed")
	ErrReaderUnavailable = errors.New("Clatch Sentinel unavailable")
	ErrComponentBundle   = errors.New("invalid Clatch component bundle")
	ErrComponentConflict = errors.New("conflicting Clatch installation")
	ErrComponentInstall  = errors.New("Clatch component installation failed")
	ErrComponentChanged  = errors.New("installed components changed since the last check")
	ErrComponentUpgrade  = errors.New("Clatch component upgrade failed")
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
	State, Summary     string
	WatchService       string
	Issues, Warnings   []string
	Verify             *Verification
	CanResume          bool
	ExternalTrial      bool
	ExpiresAt          string
	Interface, Backend string
	Denied             *uint64
}

type Verification struct {
	PFEnabled        bool
	AnchorDetached   bool     `json:",omitempty"`
	TUNDevices       []string // Detected proxy interfaces.
	AllowedTUNs      []string // Attached PF rules. nil means unknown, [] means none.
	ExpectedNetworks int
}

type Whitelist struct {
	FollowedNodes    map[string][]string `json:",omitempty"`
	GeoIPNodeMatches map[string]bool     `json:",omitempty"`
	Verified         *Status             `json:",omitempty"`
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
	Verified       *Status
	List           *Whitelist
	Applied        bool
	Added, Removed int
}

// Unix hosts use the installed policy as the source of truth.
type Unix interface {
	Settings
	Status(context.Context) (Status, error)
	Pause(context.Context, time.Duration) (Status, error)
	Resume(context.Context) (Status, error)
	List(context.Context) (Whitelist, error)
	Add(context.Context, string) (Whitelist, error)
	Remove(context.Context, string) (Whitelist, error)
	UpdateGeoIP(ctx context.Context, selection GeoIPSelection, onApply func()) (GeoIPResult, error)
}

type Mac interface {
	Unix
	SetWatchService(context.Context, bool) (Status, error)
}

// ComponentInstaller is independent of the protection trial. Only an explicit
// desktop action may request authorization. The availability check is passive.
type ComponentInstaller interface {
	CheckComponents(context.Context) Components
	InstallComponents(context.Context, Components) error
}

type Component struct {
	Version, SHA256 string
	Update          bool
}

type Components struct {
	Target      string
	CLI, Reader Component
	Failed      bool
}

func (c Components) HasUpdate() bool { return !c.Failed && (c.CLI.Update || c.Reader.Update) }

type Linux interface {
	Unix
	AuthorizedStatus(context.Context) (Status, error)
}

// Empty probe fields mean no evidence. A failed connectivity test does not
// change the independently verified guard state.
type Health struct {
	DNS, Direct, Proxy string
}

type Explanation struct {
	Address, Decision, Prefix    string
	Flow                         policy.Flow
	ConfigDecision, ConfigPrefix string
	Origins                      policy.GrantOrigins
	LANDNSRestricted             bool
	Live, Mismatch               bool
}

type Diagnoser interface {
	Check(context.Context) (Health, error)
	Explain(context.Context, netip.Addr) (Explanation, error)
}

type FlowDiagnoser interface {
	ExplainFlow(context.Context, netip.Addr, policy.Flow) (Explanation, error)
}

type DraftDiagnoser interface {
	Check(context.Context) (Health, error)
	ExplainDraft(context.Context, WindowsDraft, netip.Addr) (Explanation, error)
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

// Installer exposes a fixed, platform-specific install flow. A plan has no
// effect on protection. Other operations return a fresh read of the guard.
type Installer interface {
	Setup(ctx context.Context, step Action, input InstallInput) (InstallResult, error)
}

// AddToSaved and ResetPolicy require a saved plan. A reset replaces the
// direct list for a trial and restores the previous list on rollback.
type InstallInput struct {
	Servers     string
	AddToSaved  bool
	ResetPolicy bool
	GeoIPCN     bool
	Deadline    string
}

type InstallResult struct {
	Summary string
	Status  *Status
}
