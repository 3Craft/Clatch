package pause

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const (
	// DefaultDuration is the fail-safe auto-resume window when `clatch pause` is run without flags.
	DefaultDuration = 15 * time.Minute
	// SchemaVersion is the on-disk pause lease JSON schema version.
	SchemaVersion = 1
	fileName      = "pause.json"
)

// ErrPaused is wrapped by commands (such as reload) that refuse to override an active pause lease.
var ErrPaused = errors.New("guard is paused")

// SavedCapture records Clatch-managed traffic interception state stopped during pause so resume can restore it.
type SavedCapture struct {
	Kind   string `json:"kind"` // tproxy | routed_tproxy | managed_tun
	Config string `json:"config,omitempty"`
	Port   uint16 `json:"port,omitempty"`
}

// State is the serialized pause lease stored on disk (tmpfs by default, persistent when requested).
type State struct {
	Schema       int           `json:"schema"`
	Nonce        string        `json:"nonce"`
	Mode         string        `json:"mode"`
	ConfigPath   string        `json:"config_path"`
	PausedAt     string        `json:"paused_at"`
	ExpiresAt    string        `json:"expires_at,omitempty"`
	Persist      bool          `json:"persist"`
	Reason       string        `json:"reason,omitempty"`
	StopCapture  bool          `json:"stop_capture,omitempty"`
	SavedCapture *SavedCapture `json:"saved_capture,omitempty"`
	WatchdogPID  int           `json:"watchdog_pid,omitempty"`
}

// Locations defines the runtime (ephemeral) and persistent pause state file paths for a config.
type Locations struct {
	Runtime string
	Persist string
}

// Inspection summarizes the current pause state at a given point in time.
type Inspection struct {
	Active    bool
	Expired   bool
	Path      string
	State     State
	Remaining time.Duration
}

// runtimeDirOverride allows unit tests to redirect ephemeral pause state away from /run or /var/run.
var runtimeDirOverride string

// SetRuntimeDirForTest overrides the ephemeral runtime directory in tests and returns a restore function.
func SetRuntimeDirForTest(dir string) func() {
	prev := runtimeDirOverride
	runtimeDirOverride = dir
	return func() { runtimeDirOverride = prev }
}

func defaultRuntimeDir() string {
	if runtimeDirOverride != "" {
		return runtimeDirOverride
	}
	if runtime.GOOS == "darwin" {
		return "/var/run/clatch"
	}
	if info, err := os.Stat("/run"); err == nil && info.IsDir() {
		return "/run/clatch"
	}
	return "/var/run/clatch"
}

// LocationsFor returns the ephemeral and persistent pause lease paths for a resolved config.
func LocationsFor(mode policy.Mode, configPath, macOSStateDir string) Locations {
	runtimePath := filepath.Join(defaultRuntimeDir(), fileName)
	var persistDir string
	if mode == policy.ModeMacOS {
		persistDir = macOSStateDir
		if persistDir == "" {
			persistDir = policy.DefaultMacOSStateDir
		}
	} else {
		if configPath != "" {
			persistDir = filepath.Dir(configPath)
		} else {
			persistDir = policy.DefaultConfigDir
		}
	}
	return Locations{
		Runtime: runtimePath,
		Persist: filepath.Join(persistDir, fileName),
	}
}

// LocationsForConfig resolves pause lease paths directly from a LoadedConfig.
func LocationsForConfig(cfg policy.LoadedConfig) Locations {
	stateDir := ""
	if cfg.MacOS != nil {
		stateDir = cfg.MacOS.StateDir
	}
	return LocationsFor(cfg.Mode, cfg.Path, stateDir)
}

// Inspect checks both runtime and persistent pause files without mutating disk state.
func Inspect(locs Locations, now time.Time) (Inspection, error) {
	candidates := []string{locs.Runtime}
	if locs.Persist != "" && locs.Persist != locs.Runtime {
		candidates = append(candidates, locs.Persist)
	}
	var expired *Inspection
	for _, path := range candidates {
		if path == "" {
			continue
		}
		st, ok, err := readFile(path)
		if err != nil {
			return Inspection{}, err
		}
		if !ok {
			continue
		}
		if st.ExpiresAt == "" {
			return Inspection{Active: true, Path: path, State: st}, nil
		}
		exp, err := time.Parse(time.RFC3339, st.ExpiresAt)
		if err != nil {
			return Inspection{}, fmt.Errorf("parse pause expires_at in %s: %w", path, err)
		}
		if rem := exp.Sub(now); rem > 0 {
			return Inspection{Active: true, Path: path, State: st, Remaining: rem}, nil
		}
		if expired == nil {
			expired = &Inspection{Expired: true, Path: path, State: st}
		}
	}
	if expired != nil {
		return *expired, nil
	}
	return Inspection{}, nil
}

// Write atomically persists st to either locs.Persist or locs.Runtime and removes any stale sibling file.
func Write(locs Locations, st State) (string, error) {
	if st.Schema == 0 {
		st.Schema = SchemaVersion
	}
	if st.Nonce == "" {
		st.Nonce = NewNonce()
	}
	target := locs.Runtime
	other := locs.Persist
	if st.Persist {
		target = locs.Persist
		other = locs.Runtime
	}
	if target == "" {
		return "", fmt.Errorf("pause state path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return "", fmt.Errorf("create pause state directory %s: %w", filepath.Dir(target), err)
	}
	if err := system.WriteJSONAtomic(target, st, 0600); err != nil {
		return "", fmt.Errorf("write pause state %s: %w", target, err)
	}
	if other != "" && other != target {
		_ = os.Remove(other)
	}
	return target, nil
}

// Clear removes both runtime and persistent pause state files if present.
func Clear(locs Locations) error {
	var errs []error
	for _, path := range []string{locs.Runtime, locs.Persist} {
		if path == "" {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// NewNonce returns a random 128-bit hex token identifying a single pause lease generation.
func NewNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// FormatRemaining formats a positive duration into a clean human-readable string (e.g. "14m32s").
func FormatRemaining(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	return d.Round(time.Second).String()
}

// ActiveError formats a standardized ErrPaused error for commands blocked while paused.
func ActiveError(insp Inspection) error {
	if insp.State.ExpiresAt != "" {
		return fmt.Errorf("%w (until %s, remaining %s)", ErrPaused, insp.State.ExpiresAt, FormatRemaining(insp.Remaining))
	}
	return fmt.Errorf("%w (until manual resume)", ErrPaused)
}

func readFile(path string) (State, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, false, fmt.Errorf("parse pause state %s: %w", path, err)
	}
	return st, true, nil
}
