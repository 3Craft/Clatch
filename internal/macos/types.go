package macos

import (
	"io"
	"time"
)

const (
	ModeName      = "macos"
	GuardModeName = "pf-single-layer"

	appleSystemPFConf = "/etc/pf.conf"
	tokenFileName     = "pf.token"
	pendingFileName   = "pending-install.json"
	LockFileName      = "macos-pf.lock"
	defaultTrialSecs  = 600
)

// PendingInstall records an unconfirmed PF apply guarded by a rollback watchdog.
type PendingInstall struct {
	Nonce        string `json:"nonce"`
	ConfigPath   string `json:"config_path"`
	Anchor       string `json:"anchor"`
	AppliedAt    string `json:"applied_at"`
	RollbackAt   string `json:"rollback_at"`
	TrialSeconds int    `json:"trial_seconds"`
	WatchdogPID  int    `json:"watchdog_pid,omitempty"`
}

// PlanReport summarizes what `clatch install plan` will do on macOS.
type PlanReport struct {
	Mode           string   `json:"mode"`
	GuardMode      string   `json:"guard_mode"`
	Config         string   `json:"config"`
	Policy         string   `json:"policy"`
	Anchor         string   `json:"anchor"`
	MainPF         string   `json:"main_pf"`
	AnchorFile     string   `json:"anchor_file"`
	TableFile      string   `json:"table_file"`
	StateDir       string   `json:"state_dir"`
	DirectNetworks int      `json:"direct_networks"`
	TUNDevices     []string `json:"tun_devices"`
	SyntaxValid    bool     `json:"syntax_valid"`
	Actions        []string `json:"actions"`
	Warnings       []string `json:"warnings,omitempty"`
}

// ApplyReport summarizes a live `clatch install apply` on macOS.
type ApplyReport struct {
	Mode            string   `json:"mode"`
	GuardMode       string   `json:"guard_mode"`
	Config          string   `json:"config"`
	Policy          string   `json:"policy"`
	Anchor          string   `json:"anchor"`
	DirectNetworks  int      `json:"direct_networks"`
	TUNDevices      []string `json:"tun_devices"`
	PFToken         string   `json:"pf_token,omitempty"`
	TrialSeconds    int      `json:"trial_seconds"`
	RollbackAt      string   `json:"rollback_at,omitempty"`
	WatchdogPID     int      `json:"watchdog_pid,omitempty"`
	ConfirmCommand  string   `json:"confirm_command,omitempty"`
	RollbackCommand string   `json:"rollback_command"`
}

// ConfirmReport summarizes `clatch install confirm`.
type ConfirmReport struct {
	Confirmed   bool   `json:"confirmed"`
	Anchor      string `json:"anchor"`
	WatchdogPID int    `json:"watchdog_pid,omitempty"`
	Message     string `json:"message"`
}

// RollbackReport summarizes `clatch install rollback`.
type RollbackReport struct {
	RolledBack      bool   `json:"rolled_back"`
	Anchor          string `json:"anchor"`
	AnchorFlushed   bool   `json:"anchor_flushed"`
	SystemPFRestore bool   `json:"system_pf_restored"`
	TokenReleased   bool   `json:"token_released"`
	Message         string `json:"message"`
}

// VerifyReport reports live kernel PF enforcement verification results.
type VerifyReport struct {
	Passed             bool     `json:"passed"`
	Mode               string   `json:"mode"`
	GuardMode          string   `json:"guard_mode"`
	Config             string   `json:"config"`
	Anchor             string   `json:"anchor"`
	PFEnabled          bool     `json:"pf_enabled"`
	MainAnchorAttached bool     `json:"main_anchor_attached"`
	AnchorRuleCount    int      `json:"anchor_rule_count"`
	ExpectedNetworks   int      `json:"expected_networks"`
	LiveTableNetworks  int      `json:"live_table_networks"`
	TableMatchesPolicy bool     `json:"table_matches_policy"`
	DetectedTUNDevices []string `json:"detected_tun_devices"`
	AnchorTUNDevices   []string `json:"anchor_tun_devices"`
	TUNMatches         bool     `json:"tun_matches"`
	Issues             []string `json:"issues,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
}

// StatusReport summarizes macOS PF guard state for `clatch status`.
type StatusReport struct {
	Healthy    bool            `json:"healthy"`
	State      string          `json:"state"` // healthy, pending, degraded, inactive
	Mode       string          `json:"mode"`
	GuardMode  string          `json:"guard_mode"`
	Config     string          `json:"config"`
	Policy     string          `json:"policy"`
	Anchor     string          `json:"anchor"`
	Verify     VerifyReport    `json:"verify"`
	Pending    *PendingInstall `json:"pending,omitempty"`
	PFTokenSet bool            `json:"pf_token_set"`
}

// StatsReport summarizes live PF rule counters for `clatch stats`.
type StatsReport struct {
	Mode      string                  `json:"mode"`
	GuardMode string                  `json:"guard_mode"`
	Anchor    string                  `json:"anchor"`
	Counters  map[string]uint64       `json:"counters"`
	Labels    map[string]LabelCounter `json:"labels"`
}

// UninstallReport summarizes `clatch uninstall` dry-run or execution on macOS.
type UninstallReport struct {
	Applied    bool     `json:"applied"`
	ConfigPath string   `json:"config_path"`
	KeepConfig bool     `json:"keep_config"`
	Anchor     string   `json:"anchor"`
	Actions    []string `json:"actions"`
	Warnings   []string `json:"warnings,omitempty"`
}

// TUNInterfaceInfo describes an active utun interface on macOS.
type TUNInterfaceInfo struct {
	Name    string   `json:"name"`
	Addrs   []string `json:"addrs"`
	Matched bool     `json:"matched"`
}

// WatchOptions configures the macOS PF / utun / Mihomo self-healing watchdog loop.
type WatchOptions struct {
	ConfigPath string
	Interval   time.Duration
	Once       bool
	SyncMihomo bool
	DNSServer  string
	JSON       bool
	Out        io.Writer
}

// WatchEvent records one watchdog reconciliation outcome.
type WatchEvent struct {
	Timestamp      string   `json:"timestamp"`
	Action         string   `json:"action"` // healthy, healed_pf, healed_tun, synced_mihomo, error
	Anchor         string   `json:"anchor"`
	TUNDevices     []string `json:"tun_devices"`
	DirectNetworks int      `json:"direct_networks"`
	AddedNodes     []string `json:"added_nodes,omitempty"`
	Detail         string   `json:"detail"`
}
