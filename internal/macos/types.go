package macos

import (
	"io"
	"time"
)

const (
	ModeName          = "macos"
	GuardModeName     = "pf-single-layer"
	appleSystemPFConf = "/etc/pf.conf"
	tokenFileName     = "pf.token"
	pendingFileName   = "pending-install.json"
	LockFileName      = "macos-pf.lock"
	defaultTrialSecs  = 600
)

type TrialBackup struct {
	Policy    string `json:"policy"`
	Directory string `json:"directory"`
	Before    string `json:"before"`
	After     string `json:"after"`
}

type PendingInstall struct {
	Backup       *TrialBackup `json:"policy_backup,omitempty"`
	Nonce        string       `json:"nonce"`
	ConfigPath   string       `json:"config_path"`
	Anchor       string       `json:"anchor"`
	AppliedAt    string       `json:"applied_at"`
	RollbackAt   string       `json:"rollback_at"`
	TrialSeconds int          `json:"trial_seconds"`
	WatchdogPID  int          `json:"watchdog_pid,omitempty"`
}

type PlanReport struct {
	PlanSHA256     string   `json:"plan_sha256"`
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
	DirectCIDRs    []string `json:"direct_cidrs,omitempty"`
	TUNDevices     []string `json:"tun_devices"`
	SyntaxValid    bool     `json:"syntax_valid"`
	Actions        []string `json:"actions"`
	Warnings       []string `json:"warnings,omitempty"`
}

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

type ConfirmReport struct {
	Confirmed   bool   `json:"confirmed"`
	Anchor      string `json:"anchor"`
	WatchdogPID int    `json:"watchdog_pid,omitempty"`
	Message     string `json:"message"`
}

type RollbackReport struct {
	RolledBack      bool   `json:"rolled_back"`
	Anchor          string `json:"anchor"`
	AnchorFlushed   bool   `json:"anchor_flushed"`
	SystemPFRestore bool   `json:"system_pf_restored"`
	TokenReleased   bool   `json:"token_released"`
	Message         string `json:"message"`
}

type VerifyReport struct {
	Passed             bool     `json:"passed"`
	Mode               string   `json:"mode"`
	GuardMode          string   `json:"guard_mode"`
	Config             string   `json:"config"`
	Anchor             string   `json:"anchor"`
	PFEnabled          bool     `json:"pf_enabled"`
	MainAnchorChecked  bool     `json:"main_anchor_checked,omitempty"`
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

type WatchOptions struct {
	ConfigPath string
	Interval   time.Duration
	Once       bool
	SyncMihomo bool
	DNSServer  string
	JSON       bool
	Out        io.Writer
}
