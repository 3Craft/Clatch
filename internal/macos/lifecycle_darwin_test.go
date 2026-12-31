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
	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

func TestPlanDigestIncludesEffectiveRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	plan := func(prefix, device, anchor string) string {
		t.Helper()
		raw := `{"schema":1,"networks":["` + prefix + `"]}`
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg := policy.MacOSConfig{Schema: 1, Platform: "macos", Policy: path, Anchor: anchor}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		rules, err := firewall.RenderMacOSPF(cfg, []string{device}, "")
		if err != nil {
			t.Fatal(err)
		}
		got, err := planSHA256(cfg, rules)
		if err != nil || len(got) != 64 {
			t.Fatalf("invalid plan digest %q, %v", got, err)
		}
		return got
	}
	before := plan("192.0.2.1/32", "utun1", identity.Guard)
	if before != plan("192.0.2.1/32", "utun1", identity.Guard) ||
		before == plan("192.0.2.2/32", "utun1", identity.Guard) ||
		before == plan("192.0.2.1/32", "utun2", identity.Guard) ||
		before == plan("192.0.2.1/32", "utun1", identity.LegacyGuard) {
		t.Fatal("digest must change if the configuration or effective rules change")
	}
}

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

func TestWatchReloadHonorsNewPause(t *testing.T) {
	defer pause.SetRuntimeDirForTest(t.TempDir())()
	cfg := policy.MacOSConfig{StateDir: t.TempDir()}
	path := filepath.Join(cfg.StateDir, "config.json")
	locs := pause.LocationsFor(policy.ModeMacOS, path, cfg.StateDir)
	if _, err := pause.Write(locs, pause.State{Nonce: "new-lease", ConfigPath: path}); err != nil {
		t.Fatal(err)
	}
	if _, err := reloadConfig(path, cfg, false); !errors.Is(err, pause.ErrPaused) {
		t.Fatalf("expected pause before reload, got %v", err)
	}
}

func TestWatchReloadRejectsPreMigrationConfig(t *testing.T) {
	dir := t.TempDir()
	polPath, cfgPath := filepath.Join(dir, "policy.json"), filepath.Join(dir, "config.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	raw := `{"schema":1,"platform":"macos","policy":"` + polPath + `","state_dir":"` + dir + `","anchor":"` + identity.Guard + `"}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	stale := policy.MacOSConfig{StateDir: dir, Anchor: identity.LegacyGuard}
	if _, err := readLockedConfig(cfgPath, stale); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("expected stale watch rejection, got %v", err)
	}
}

func TestWatchReloadAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cfg := policy.MacOSConfig{StateDir: t.TempDir(), Anchor: identity.LegacyGuard}
	if _, err := reloadConfigContext(ctx, filepath.Join(cfg.StateDir, "removed.json"), cfg, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation before reading the removed config, got %v", err)
	}
}

func TestMacOSRootErrorsWrapPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test requires non-root execution")
	}
	if _, err := SetWatchService(true); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("SetWatchService expected os.ErrPermission, got: %v", err)
	}
	if _, err := InstallApply("/nonexistent.json", 60, false, "", TrialChanges{}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("InstallApply expected os.ErrPermission, got: %v", err)
	}
	if _, err := InstallConfirm("/nonexistent.json", ""); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("InstallConfirm expected os.ErrPermission, got: %v", err)
	}
	if _, err := InstallRollback("/nonexistent.json", ""); !errors.Is(err, os.ErrPermission) {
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
	if err := runWatchdogLocked(policy.DefaultConfigPath, stateDir, "nonce-1", func(string) error {
		rolledBack = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rolledBack {
		t.Fatal("watchdog should not roll back after pending-install.json was removed")
	}

	// Mismatched nonce (superseded by newer apply) -> rollback must NOT run.
	if err := os.WriteFile(pendingPath, []byte(`{"nonce":"nonce-2","anchor":"com.clatch.guard","config_path":"/etc/clatch/config.json"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runWatchdogLocked(policy.DefaultConfigPath, stateDir, "nonce-1", func(string) error {
		rolledBack = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if rolledBack {
		t.Fatal("watchdog should not roll back when nonce does not match")
	}

	// Matching nonce -> rollback MUST run under lock.
	if err := runWatchdogLocked(policy.DefaultConfigPath, stateDir, "nonce-2", func(anchor string) error {
		if anchor != identity.LegacyGuard {
			t.Fatalf("lost original pending anchor %s", anchor)
		}
		rolledBack = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !rolledBack {
		t.Fatal("watchdog should roll back when pending nonce matches")
	}
	for _, bad := range []string{
		`not-json`,
		`{"nonce":"nonce-2","anchor":"../invalid","config_path":"/etc/clatch/config.json"}`,
		`{"nonce":"nonce-2","anchor":"com.clatch.guard","config_path":"/etc/other.json"}`,
	} {
		if err := os.WriteFile(pendingPath, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runWatchdogLocked(policy.DefaultConfigPath, stateDir, "nonce-2", func(string) error {
			t.Fatal("unexpected rollback of another installation")
			return nil
		}); err == nil {
			t.Fatal("unexpected pending identity accepted")
		}
	}
}

func TestPendingForRollbackRefusesUntrustedFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, pendingFileName)
	if err := os.WriteFile(path, []byte(`{"nonce":"n","anchor":"com.clatch.guard","config_path":"/etc/clatch/config.json"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0664); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pendingForRollback(dir); err == nil {
		t.Fatal("group-writable timer record accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	alias := t.TempDir()
	if err := os.Symlink(path, filepath.Join(alias, pendingFileName)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pendingForRollback(alias); err == nil {
		t.Fatal("symlinked timer record accepted")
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

	// An arbitrary file at an old label is never an uninstall target.
	plistPath := filepath.Join(ldDir, "com.clatch.test.plist")
	if err := os.WriteFile(plistPath, []byte("<plist/>"), 0644); err != nil {
		t.Fatal(err)
	}
	rep, err = Uninstall(cfgPath, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Actions) == 0 || !strings.Contains(rep.Actions[0], plistPath) || !strings.HasPrefix(rep.Actions[0], "Preserve ") {
		t.Fatalf("expected preservation of unmanaged plist, got: %v", rep.Actions)
	}
}

func TestInstallTrialChecks(t *testing.T) {
	const until = "2099-01-02T03:04:05Z"
	for _, tc := range []struct {
		deadline, expected        string
		pending, confirm, allowed bool
	}{
		{"", "", false, false, true}, // Ordinary CLI rollback remains available.
		{"", until, false, false, false},
		{until, until, false, true, false},
		{"2099-02-02T03:04:05Z", until, true, false, false},
		{until, until, true, true, true},
		{until, until, true, false, true},
		{"2000-01-01T00:00:00Z", "2000-01-01T00:00:00Z", true, true, false},
		{"2000-01-01T00:00:00Z", "2000-01-01T00:00:00Z", true, false, true},
	} {
		err := checkTrial(PendingInstall{RollbackAt: tc.deadline}, tc.pending, tc.expected, tc.confirm)
		if (err == nil) != tc.allowed {
			t.Fatalf("trial %+v: %v", tc, err)
		}
	}
}

func TestRequireInactiveGuard(t *testing.T) {
	for _, scenario := range []string{"inactive", "attached", "unreadable", "token", "paused", "pending"} {
		t.Run(scenario, func(t *testing.T) {
			defer pause.SetRuntimeDirForTest(t.TempDir())()
			cfg := policy.MacOSConfig{StateDir: t.TempDir(), Anchor: identity.Guard}
			path := filepath.Join(cfg.StateDir, "config.json")
			switch scenario {
			case "paused":
				if _, err := pause.Write(pause.LocationsFor(policy.ModeMacOS, path, cfg.StateDir), pause.State{ConfigPath: path}); err != nil {
					t.Fatal(err)
				}
			case "token":
				if err := os.WriteFile(filepath.Join(cfg.StateDir, tokenFileName), []byte("test"), 0600); err != nil {
					t.Fatal(err)
				}
			case "pending":
				if err := os.WriteFile(filepath.Join(cfg.StateDir, pendingFileName), []byte(`{"nonce":"n","config_path":"/a","anchor":"custom.anchor"}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := requireInactiveGuard(path, cfg, func(anchor string) (bool, error) {
				if anchor != cfg.Anchor {
					t.Fatal(anchor)
				}
				if scenario == "unreadable" {
					return false, os.ErrPermission
				}
				return scenario == "attached", nil
			})
			if (err == nil) != (scenario == "inactive") {
				t.Fatalf("unexpected guard check: %v", err)
			}
		})
	}
}

func TestPrepareSavedTrial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	const raw = `{"schema":1,"networks":["9.9.9.9/32"],"metadata":{"macos_followed_nodes":{"node.example.org":["8.8.8.8"]}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := policy.MacOSConfig{Schema: 1, Platform: "macos", Anchor: identity.Guard, Policy: path}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	tuns := []string{"utun1024"}
	digest := func(tuns []string) string {
		t.Helper()
		rules, err := firewall.RenderMacOSPF(cfg, tuns, "")
		if err != nil {
			t.Fatal(err)
		}
		sum, err := planSHA256(cfg, rules)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	sum := digest(tuns)
	for _, tc := range []struct {
		devices  []string
		expected string
		ip       string
	}{
		{nil, digest(nil), "1.1.1.1"}, {[]string{"utun0"}, sum, "1.1.1.1"},
		{tuns, sum, "198.18.0.3"}, {tuns, sum, "1.1.1.0/24"}, {tuns, sum, "invalid"},
	} {
		if _, err := prepareTrialLocked(&cfg, tc.devices, tc.expected, TrialChanges{ServerIPs: []string{tc.ip}}); err == nil {
			t.Fatal(tc)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != raw {
			t.Fatal("policy changed", err)
		}
	}
	if _, err := prepareTrialLocked(&cfg, tuns, sum, TrialChanges{ServerIPs: []string{"1.1.1.1", "9.9.9.9"}}); err != nil {
		t.Fatal(err)
	}
	if cfg.DirectCount() != 3 || len(cfg.FollowedNodes["node.example.org"]) != 1 || digest(tuns) == sum {
		t.Fatal("lost saved networks", cfg)
	}
	if _, err := prepareTrialLocked(&cfg, tuns, sum, TrialChanges{ServerIPs: []string{"1.0.0.1"}}); err == nil {
		t.Fatal("accepted stale plan")
	}
}
