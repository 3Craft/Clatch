package engine

import (
	"time"

	"clatch-gateway/internal/policy"
)

// VerifyReport is the unified guard verification output across Linux single-arm, OpenWrt routed-WAN, and macOS PF.
type VerifyReport struct {
	OK        bool           `json:"ok"`
	Passed    bool           `json:"passed"`
	Mode      string         `json:"mode"`
	GuardMode string         `json:"guard_mode"`
	Config    string         `json:"config"`
	Summary   string         `json:"summary,omitempty"`
	Issues    []string       `json:"issues,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// StatusReport is the unified runtime status output across all supported platforms.
type StatusReport struct {
	State     string         `json:"state"` // healthy | paused | pending | degraded | inactive | unconfigured
	Healthy   bool           `json:"healthy"`
	Mode      string         `json:"mode"`
	GuardMode string         `json:"guard_mode"`
	Config    string         `json:"config"`
	Summary   string         `json:"summary"`
	Issues    []string       `json:"issues,omitempty"`
	Warnings  []string       `json:"warnings,omitempty"`
	NextSteps []string       `json:"next_steps,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// StatsReport is the unified packet/evaluation counter output across Linux TCX, OpenWrt TCX, and macOS PF.
type StatsReport struct {
	Mode       string                       `json:"mode"`
	GuardMode  string                       `json:"guard_mode"`
	Config     string                       `json:"config"`
	AllowTotal uint64                       `json:"allow_total"`
	DenyTotal  uint64                       `json:"deny_total"`
	Counters   map[string]uint64            `json:"counters,omitempty"`
	Uplinks    map[string]map[string]uint64 `json:"uplinks,omitempty"`
	Anchor     string                       `json:"anchor,omitempty"`
	Labels     map[string]any               `json:"labels,omitempty"`
}

// UninstallOptions configures a cross-platform uninstall preview or execution.
type UninstallOptions struct {
	ConfigPath string
	KeepConfig bool
	Apply      bool
}

// UninstallReport is the unified uninstall preview/execution report across all platforms.
type UninstallReport struct {
	Mode       string   `json:"mode"`
	GuardMode  string   `json:"guard_mode"`
	Config     string   `json:"config,omitempty"`
	Anchor     string   `json:"anchor,omitempty"`
	Applied    bool     `json:"applied"`
	KeepConfig bool     `json:"keep_config"`
	Actions    []string `json:"actions"`
	Warnings   []string `json:"warnings,omitempty"`
}

// ExplainReport is the unified IP explanation result across all platforms.
type ExplainReport struct {
	Flow      policy.Flow         `json:"flow,omitzero"`
	Origins   policy.GrantOrigins `json:"config_origins,omitzero"`
	Evidence  string              `json:"evidence,omitempty"`
	Config    string              `json:"config"`
	Mode      string              `json:"mode"`
	GuardMode string              `json:"guard_mode"`
	Live      bool                `json:"live"`
	Verdict   policy.Verdict      `json:"verdict"`
	LiveMatch *bool               `json:"live_matches_config,omitempty"`
	LiveCheck *policy.Verdict     `json:"live_verdict,omitempty"`
	NextSteps []string            `json:"next_steps,omitempty"`
}

// WatchOptions configures the platform-agnostic self-healing watch loop.
type WatchOptions struct {
	ConfigPath string
	Interval   int // seconds; defaults to 3
	Once       bool
	SyncMihomo bool
	DNSServer  string
	JSON       bool
}

// WatchEvent records one state transition or reconciliation action in `clatch watch`.
type WatchEvent struct {
	Timestamp      string   `json:"timestamp"`
	Action         string   `json:"action"` // steady | reloaded | mihomo_synced | paused | resumed | error
	Mode           string   `json:"mode,omitempty"`
	Anchor         string   `json:"anchor,omitempty"`
	TUNDevices     []string `json:"tun_devices,omitempty"`
	DirectNetworks int      `json:"direct_networks,omitempty"`
	Detail         string   `json:"detail,omitempty"`
}

// PauseOptions configures a cross-platform temporary pause of guard enforcement.
type PauseOptions struct {
	ConfigPath  string
	Duration    time.Duration
	UntilResume bool
	Persist     bool
	StopCapture bool
	Reason      string
}

// PauseReport summarizes the outcome of `clatch pause`.
type PauseReport struct {
	Mode           string   `json:"mode"`
	GuardMode      string   `json:"guard_mode"`
	Config         string   `json:"config"`
	Paused         bool     `json:"paused"`
	AlreadyPaused  bool     `json:"already_paused,omitempty"`
	PausedAt       string   `json:"paused_at"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Remaining      string   `json:"remaining,omitempty"`
	Persist        bool     `json:"persist"`
	Reason         string   `json:"reason,omitempty"`
	CaptureStopped bool     `json:"capture_stopped,omitempty"`
	WatchdogPID    int      `json:"watchdog_pid,omitempty"`
	Actions        []string `json:"actions,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	ResumeCommand  string   `json:"resume_command"`
}

// ResumeOptions configures restoring guard enforcement after a pause.
type ResumeOptions struct {
	ConfigPath    string
	ExpectedNonce string
}

// ResumeReport summarizes the outcome of `clatch resume`.
type ResumeReport struct {
	Mode            string   `json:"mode"`
	GuardMode       string   `json:"guard_mode"`
	Config          string   `json:"config"`
	Resumed         bool     `json:"resumed"`
	WasPaused       bool     `json:"was_paused"`
	Skipped         bool     `json:"skipped,omitempty"`
	CaptureRestored bool     `json:"capture_restored,omitempty"`
	Actions         []string `json:"actions,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}
