//go:build darwin

package macos

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/policy"
)

func TestStageAndWritePFFilesPreservesLiveFilesOnSyntaxFailure(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "macos.json")
	liveTable := filepath.Join(dir, "pf.table.conf")
	liveAnchor := filepath.Join(dir, "pf.anchor.conf")
	liveMain := filepath.Join(dir, "pf.main.conf")
	stateDir := filepath.Join(dir, "state")

	rawCfg := `{
		"schema": 1,
		"platform": "macos",
		"policy": "` + polPath + `",
		"anchor": "com.clatch.guard",
		"main_pf": "` + liveMain + `",
		"anchor_file": "` + liveAnchor + `",
		"table_file": "` + liveTable + `",
		"state_dir": "` + stateDir + `"
	}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Seed pre-existing live files.
	for path, sentinel := range map[string]string{
		liveTable:  "EXISTING-TABLE\n",
		liveAnchor: "EXISTING-ANCHOR\n",
		liveMain:   "EXISTING-MAIN\n",
	} {
		if err := os.WriteFile(path, []byte(sentinel), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Syntax check failure must leave all live PF files completely untouched.
	syntaxErr := errors.New("synthetic pfctl syntax error")
	if err := stageAndWritePFFiles(cfg, []string{"utun9"}, true, func(path string) error {
		if strings.HasSuffix(path, "anchor.conf") {
			return syntaxErr
		}
		return nil
	}); !errors.Is(err, syntaxErr) {
		t.Fatalf("expected syntaxErr, got: %v", err)
	}
	for path, sentinel := range map[string]string{
		liveTable:  "EXISTING-TABLE\n",
		liveAnchor: "EXISTING-ANCHOR\n",
		liveMain:   "EXISTING-MAIN\n",
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != sentinel {
			t.Fatalf("live file %s was corrupted on syntax failure: got %q, want %q", path, string(got), sentinel)
		}
	}

	// Passing real pfctl -nf syntax validation atomically writes all live files referencing final paths.
	if err := stageAndWritePFFiles(cfg, []string{"utun9"}, true, CheckPFFileSyntax); err != nil {
		t.Fatalf("stageAndWritePFFiles failed with valid rules: %v", err)
	}
	gotAnchor, err := os.ReadFile(liveAnchor)
	if err != nil || !strings.Contains(string(gotAnchor), liveTable) || !strings.Contains(string(gotAnchor), "utun9") {
		t.Fatalf("unexpected live anchor content: %q (err=%v)", string(gotAnchor), err)
	}
	gotMain, err := os.ReadFile(liveMain)
	if err != nil || !strings.Contains(string(gotMain), liveAnchor) {
		t.Fatalf("unexpected live main PF content: %q (err=%v)", string(gotMain), err)
	}
}

func TestMacOSRootErrorsWrapPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test requires non-root execution")
	}
	if _, err := InstallApply("/nonexistent.json", 60); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("InstallApply expected os.ErrPermission, got: %v", err)
	}
	if _, err := InstallConfirm("/nonexistent.json"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("InstallConfirm expected os.ErrPermission, got: %v", err)
	}
	if _, err := InstallRollback("/nonexistent.json"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("InstallRollback expected os.ErrPermission, got: %v", err)
	}
	if _, err := Reload("/nonexistent.json"); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Reload expected os.ErrPermission, got: %v", err)
	}
	if _, err := Pause("/nonexistent.json", engine.PauseOptions{}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Pause expected os.ErrPermission, got: %v", err)
	}
	if _, err := Resume("/nonexistent.json", engine.ResumeOptions{}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Resume expected os.ErrPermission, got: %v", err)
	}
	if _, err := Watch(context.Background(), WatchOptions{ConfigPath: "/nonexistent.json", Once: true}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Watch expected os.ErrPermission, got: %v", err)
	}
	if err := StreamPFLog(context.Background(), "pflog0", 1, nil, nil); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("StreamPFLog expected os.ErrPermission, got: %v", err)
	}
}

func TestRunWatchdogLockedChecksNonceAtomically(t *testing.T) {
	stateDir := t.TempDir()
	pendingPath := filepath.Join(stateDir, pendingFileName)

	// No pending file (already confirmed) -> rollback must NOT run.
	rolledBack := false
	if err := runWatchdogLocked("com.clatch.guard", stateDir, "nonce-1", func() error {
		rolledBack = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rolledBack {
		t.Fatal("watchdog should not roll back after pending-install.json was removed")
	}

	// Mismatched nonce (superseded by newer apply) -> rollback must NOT run.
	if err := os.WriteFile(pendingPath, []byte(`{"nonce":"nonce-2"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runWatchdogLocked("com.clatch.guard", stateDir, "nonce-1", func() error {
		rolledBack = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rolledBack {
		t.Fatal("watchdog should not roll back when nonce does not match")
	}

	// Matching nonce -> rollback MUST run under lock.
	if err := runWatchdogLocked("com.clatch.guard", stateDir, "nonce-2", func() error {
		rolledBack = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !rolledBack {
		t.Fatal("watchdog should roll back when pending nonce matches")
	}
}

func TestUninstallPreviewIncludesLaunchDaemonWhenPresent(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "macos.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{"schema":1,"platform":"macos","policy":"`+polPath+`","anchor":"com.clatch.test"}`), 0600); err != nil {
		t.Fatal(err)
	}

	ldDir := t.TempDir()
	prevDir := launchDaemonDir
	launchDaemonDir = ldDir
	defer func() { launchDaemonDir = prevDir }()

	// Without plist -> no LaunchDaemon action.
	rep, err := Uninstall(cfgPath, true, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range rep.Actions {
		if strings.Contains(act, "LaunchDaemon") {
			t.Fatalf("unexpected LaunchDaemon action when plist absent: %v", rep.Actions)
		}
	}

	// With plist -> LaunchDaemon unload/remove appears first.
	plistPath := filepath.Join(ldDir, "com.clatch.test.plist")
	if err := os.WriteFile(plistPath, []byte("<plist/>"), 0644); err != nil {
		t.Fatal(err)
	}
	rep, err = Uninstall(cfgPath, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Actions) == 0 || !strings.Contains(rep.Actions[0], plistPath) {
		t.Fatalf("expected LaunchDaemon cleanup as first uninstall action, got: %v", rep.Actions)
	}
}
