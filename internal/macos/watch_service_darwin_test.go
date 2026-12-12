package macos

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
)

// Exercise real file publication and Apple's plist parser, but never load a
// system service. No launchctl invocation may escape this recorder.
type launchFixture struct {
	job     watchJob
	loaded  bool
	fail    string
	changes []string
}

func watchFixture(t *testing.T) *launchFixture {
	t.Helper()
	return watchFixtureFor(t, newWatchJob("com.clatch.menu.lab", policy.DefaultConfigPath))
}

func watchFixtureFor(t *testing.T, job watchJob) *launchFixture {
	t.Helper()
	f := &launchFixture{job: job}
	f.job.owner = uint32(os.Geteuid())
	f.job.path = filepath.Join(t.TempDir(), f.job.label+".plist")
	missing := exec.Command("/bin/sh", "-c", "exit 113").Run()
	f.job.run = func(ctx context.Context, args ...string) error {
		t.Helper()
		if args[0] == f.fail {
			return errors.New("synthetic launchctl failure")
		}
		if slices.Equal(args, []string{"print", "system/" + f.job.label}) {
			if !f.loaded {
				return missing
			}
			return nil
		}
		if len(args) != 3 || args[1] != "system" || args[2] != f.job.path ||
			(args[0] != "bootstrap" && args[0] != "bootout") {
			t.Fatalf("unexpected launchctl invocation %q", args)
		}
		if data, err := os.ReadFile(f.job.path); err != nil || !bytes.Equal(data, f.job.plist) {
			t.Fatalf("unexpected job file: %s, %v", data, err)
		}
		f.loaded = args[0] == "bootstrap"
		f.changes = append(f.changes, args[0])
		return nil
	}
	return f
}

func TestWatchServiceLifecycle(t *testing.T) {
	f, ctx := watchFixture(t), t.Context()
	check := func(want string) {
		t.Helper()
		if state, err := f.job.state(ctx); err != nil || state != want {
			t.Fatalf("state=%s want=%s err=%v", state, want, err)
		}
	}
	check("absent")
	for range 2 {
		if err := f.job.set(ctx, true); err != nil {
			t.Fatal(err)
		}
		check("loaded")
	}
	data, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "ProgramArguments", "json", "-o", "-", f.job.path).Output()
	var args []string
	if err != nil || json.Unmarshal(data, &args) != nil ||
		!slices.Equal(args, []string{"/usr/local/bin/clatch", "watch", "--config", "/etc/clatch/config.json", "--interval", "3"}) {
		t.Fatalf("invalid startup arguments %s, %v", data, err)
	}
	f.loaded = false
	check("unloaded")
	if err := f.job.set(ctx, true); err != nil {
		t.Fatal(err)
	}
	check("loaded")
	f.fail = "bootout"
	if err := f.job.set(ctx, false); err == nil {
		t.Fatal("bootout failure ignored")
	}
	check("loaded")
	f.fail = ""
	for range 2 {
		if err := f.job.set(ctx, false); err != nil {
			t.Fatal(err)
		}
		check("absent")
	}
	if !slices.Equal(f.changes, []string{"bootstrap", "bootstrap", "bootout"}) {
		t.Fatalf("unexpected changes %q", f.changes)
	}
}

func TestWatchServiceFailedBootstrap(t *testing.T) {
	f, ctx := watchFixture(t), t.Context()
	f.fail = "bootstrap"
	if err := f.job.set(ctx, true); err == nil {
		t.Fatal("bootstrap failure ignored")
	}
	if _, err := os.Lstat(f.job.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed new installation left a startup job")
	}
	if _, err := f.job.publish(); err != nil {
		t.Fatal(err)
	}
	if err := f.job.set(ctx, true); err == nil {
		t.Fatal("bootstrap failure ignored")
	}
	if state, err := f.job.state(ctx); err != nil || state != "unloaded" {
		t.Fatalf("lost preexisting job: %s, %v", state, err)
	}
}

func TestWatchServiceWaitsForBootout(t *testing.T) {
	f := watchFixture(t)
	if err := f.job.set(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	run := f.job.run
	stopping := false
	f.job.run = func(ctx context.Context, args ...string) error {
		if args[0] == "bootout" {
			stopping = true
		} else if args[0] == "print" && stopping {
			stopping = false
			return nil
		}
		return run(ctx, args...)
	}
	if err := f.job.set(t.Context(), false); err != nil || stopping {
		t.Fatalf("bootout did not wait for the original job: %v", err)
	}
}

func TestRollbackStopsOnlyManagedWatch(t *testing.T) {
	f := watchFixture(t)
	if err := f.job.set(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if err := f.job.stopForRollback(); err != nil || f.loaded {
		t.Fatalf("managed job would undo rollback: %v", err)
	}
	if err := os.WriteFile(f.job.path, []byte("custom"), 0644); err != nil {
		t.Fatal(err)
	}
	f.loaded = true
	if err := f.job.stopForRollback(); err != nil || !f.loaded {
		t.Fatalf("unexpected change to external service: %v", err)
	}
}

func TestWatchServiceNeverTakesOver(t *testing.T) {
	for _, kind := range []string{"other-label-owner", "custom", "symlink", "inspect-error", "wrong-owner", "writable"} {
		t.Run(kind, func(t *testing.T) {
			f, ctx := watchFixture(t), t.Context()
			switch kind {
			case "other-label-owner":
				f.loaded = true
			case "custom":
				data := bytes.Clone(f.job.plist)
				data[0] = '!'
				if err := os.WriteFile(f.job.path, data, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("unrelated.plist", f.job.path); err != nil {
					t.Fatal(err)
				}
			case "inspect-error":
				f.fail = "print"
			case "wrong-owner", "writable":
				if _, err := f.job.publish(); err != nil {
					t.Fatal(err)
				}
				if kind == "wrong-owner" {
					f.job.owner++
				} else if err := os.Chmod(f.job.path, 0664); err != nil {
					t.Fatal(err)
				}
			}
			for _, enable := range []bool{true, false} {
				if err := f.job.set(ctx, enable); err == nil || len(f.changes) != 0 {
					t.Fatalf("unexpected service change: %q", f.changes)
				}
			}
			if kind == "custom" || kind == "symlink" {
				if _, err := f.job.publish(); !errors.Is(err, os.ErrExist) {
					t.Fatal("overwrote a different job")
				}
			}
		})
	}
}

func watchFixtures(t *testing.T, anchor string) ([]watchJob, map[string]*launchFixture) {
	t.Helper()
	jobs := watchJobs(anchor, policy.DefaultConfigPath)
	fixtures := make(map[string]*launchFixture)
	for i, job := range jobs {
		if _, ok := fixtures[job.label]; ok {
			t.Fatalf("duplicate label %s", job.label)
		}
		f := watchFixtureFor(t, job)
		fixtures[job.label], jobs[i] = f, f.job
	}
	return jobs, fixtures
}

func TestWatchServiceNewAndExistingLabels(t *testing.T) {
	const custom = "custom.pf.lab"
	for _, label := range []string{"", identity.LegacyGuard, custom, identity.Watch} {
		t.Run("existing="+label, func(t *testing.T) {
			ctx := t.Context()
			jobs, fixtures := watchFixtures(t, custom)
			want := identity.Watch
			if label != "" {
				want = label
				if _, err := fixtures[label].job.publish(); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if state, err := setWatchJobs(ctx, jobs, true); err != nil || state != "loaded" {
					t.Fatalf("enable %s: %s, %v", label, state, err)
				}
			}
			if state, err := setWatchJobs(ctx, jobs, false); err != nil || state != "absent" {
				t.Fatalf("disable %s: %s, %v", label, state, err)
			}
			for name, f := range fixtures {
				if (name == want && !slices.Equal(f.changes, []string{"bootstrap", "bootout"})) ||
					(name != want && len(f.changes) != 0) {
					t.Errorf("unexpected changes to %s: %v", name, f.changes)
				}
			}
		})
	}
}

func TestWatchMigrationPreservesState(t *testing.T) {
	const custom = "custom.pf.lab"
	for _, label := range []string{identity.LegacyGuard, custom, identity.Watch} {
		for _, state := range []string{"absent", "loaded", "unloaded"} {
			t.Run(label+"/"+state, func(t *testing.T) {
				ctx := t.Context()
				jobs, fixtures := watchFixtures(t, label)
				old := fixtures[label]
				if state != "absent" {
					if _, err := old.job.publish(); err != nil {
						t.Fatal(err)
					}
					old.loaded = state == "loaded"
				}
				m, err := inspectWatchJobs(ctx, jobs)
				if err != nil || m.state != state || m.needsRename() != (state != "absent" && label != identity.Watch) {
					t.Fatalf("inspect %s: %s (%s), %v", label, m.description(), m.state, err)
				}
				if err := m.stop(ctx); err != nil {
					t.Fatal(err)
				}
				if old.loaded {
					t.Fatal("old watch still running during PF switch")
				}
				if err := m.start(ctx); err != nil {
					t.Fatal(err)
				}
				now, err := inspectWatchJobs(ctx, jobs)
				if err != nil || now.job.label != identity.Watch || now.state != state || now.needsRename() {
					t.Fatalf("after migration: %s (%s), %v", now.description(), now.state, err)
				}
				// Even a later PF verification failure must be recoverable.
				for range 2 {
					if err := m.restore(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if err := m.expect(ctx, m.job, state); err != nil {
					t.Fatal(err)
				}
				if state != "loaded" && (len(old.changes) != 0 || len(fixtures[identity.Watch].changes) != 0) {
					t.Fatal("unexpected start of inactive watch")
				}
			})
		}
	}
}

func TestWatchMigrationFailureRestoresOriginal(t *testing.T) {
	for _, failure := range []string{"bootout", "bootstrap", "partial-bootstrap"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			jobs, fixtures := watchFixtures(t, identity.LegacyGuard)
			old, dest := fixtures[identity.LegacyGuard], fixtures[identity.Watch]
			if err := old.job.set(ctx, true); err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "bootout":
				old.fail = failure
			case "bootstrap":
				dest.fail = failure
			case "partial-bootstrap":
				run := jobs[0].run
				jobs[0].run = func(ctx context.Context, args ...string) error {
					if err := run(ctx, args...); err != nil {
						return err
					}
					if args[0] == "bootstrap" {
						return errors.New("launchctl failed after loading")
					}
					return nil
				}
			}
			m, err := inspectWatchJobs(ctx, jobs)
			if err != nil {
				t.Fatal(err)
			}
			if err = m.stop(ctx); err == nil {
				err = m.start(ctx)
			}
			if err == nil {
				t.Fatalf("ignored %s", failure)
			}
			if err := m.restore(ctx); err != nil {
				t.Fatal(err)
			}
			if err := m.expect(ctx, old.job, "loaded"); err != nil || dest.loaded {
				t.Fatalf("failed to restore original watch: %v", err)
			}
		})
	}
}

func TestWatchConflictNeverMutates(t *testing.T) {
	for _, kind := range []string{"manual", "duplicate", "indeterminate", "loaded-without-file"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			jobs, fixtures := watchFixtures(t, identity.Guard)
			old, dest := fixtures[identity.LegacyGuard], fixtures[identity.Watch]
			if _, err := old.job.publish(); err != nil {
				t.Fatal(err)
			}
			old.loaded = true
			want := "external"
			switch kind {
			case "manual":
				if err := os.WriteFile(dest.job.path, []byte("custom"), 0644); err != nil {
					t.Fatal(err)
				}
			case "duplicate":
				if _, err := dest.job.publish(); err != nil {
					t.Fatal(err)
				}
				want = "unknown"
			case "indeterminate":
				dest.fail, want = "print", "unknown"
			case "loaded-without-file":
				dest.loaded = true
			}
			if m, err := inspectWatchJobs(ctx, jobs); err == nil || m.state != want {
				t.Fatalf("unexpected inspection: %s, %v", m.state, err)
			}
			for _, enable := range []bool{true, false} {
				if _, err := setWatchJobs(ctx, jobs, enable); err == nil {
					t.Fatal("conflicting jobs unexpectedly changed")
				}
			}
			for _, f := range fixtures {
				if len(f.changes) != 0 {
					t.Fatalf("unexpected changes to %s: %v", f.job.label, f.changes)
				}
			}
		})
	}
}

func TestWatchMigrationPreservesConcurrentChanges(t *testing.T) {
	for _, when := range []string{"before-stop", "before-start", "before-restore"} {
		t.Run(when, func(t *testing.T) {
			ctx := t.Context()
			jobs, fixtures := watchFixtures(t, identity.LegacyGuard)
			old, dest := fixtures[identity.LegacyGuard], fixtures[identity.Watch]
			if _, err := old.job.publish(); err != nil {
				t.Fatal(err)
			}
			old.loaded = true
			m, err := inspectWatchJobs(ctx, jobs)
			if err != nil {
				t.Fatal(err)
			}
			if when != "before-stop" {
				if err := m.stop(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if when == "before-restore" {
				if err := m.start(ctx); err != nil {
					t.Fatal(err)
				}
			}
			// Even the exact template is a different installation if another
			// administrator replaced the inode since the transaction began.
			tmp := dest.job.path + ".other"
			if err := os.WriteFile(tmp, dest.job.plist, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, dest.job.path); err != nil {
				t.Fatal(err)
			}
			switch when {
			case "before-stop":
				if err := m.stop(ctx); err == nil || !old.loaded {
					t.Fatal("failed to reject a second job before stopping the original")
				}
			case "before-start":
				if err := m.start(ctx); err == nil {
					t.Fatal("failed to reject a competing destination")
				}
			}
			if err := m.restore(ctx); (err == nil) != (when == "before-stop") {
				t.Fatalf("restore error: %v", err)
			}
			if ours, err := dest.job.ownsPlist(); !ours || err != nil {
				t.Fatalf("concurrent destination was removed: %v", err)
			}
			if old.loaded && dest.loaded {
				t.Fatal("both jobs are active")
			}
		})
	}
}
