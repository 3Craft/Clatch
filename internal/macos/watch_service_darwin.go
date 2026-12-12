package macos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const watchBinary = "/usr/local/bin/clatch"

// Only manage jobs we created. A manually rendered plist may contain custom
// DNS or node-import settings, even when its label matches the PF anchor.
type watchJob struct {
	label, path string
	plist       []byte
	owner       uint32 // Root for launchd. Fixtures own a private temporary directory.
	run         func(context.Context, ...string) error
}

func newWatchJob(label, config string) watchJob {
	plist := firewall.RenderMacOSLaunchDaemon(label, watchBinary, config, 3*time.Second, false, "")
	return watchJob{
		label: label, path: launchDaemonPlistPath(label),
		plist: []byte(plist + "<!-- Managed by clatch install enable-watch -->\n"),
		run: func(ctx context.Context, args ...string) error {
			_, err := system.CommandStdoutContext(ctx, "", "/bin/launchctl", args...)
			return err
		},
	}
}

func (j watchJob) ownsPlist() (bool, error) {
	info, err := os.Lstat(j.path)
	if err != nil {
		return false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != j.owner || !info.Mode().IsRegular() || info.Size() != int64(len(j.plist)) || info.Mode().Perm()&022 != 0 {
		return false, nil
	}
	data, err := os.ReadFile(j.path)
	return bytes.Equal(data, j.plist), err
}

func (j watchJob) state(ctx context.Context) (string, error) {
	present, err := j.ownsPlist()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "unknown", err
	}
	if err == nil && !present {
		return "external", nil
	}
	// Use only the exit status. The human-readable print format is unstable.
	err = j.run(ctx, "print", "system/"+j.label)
	if err == nil {
		if !present {
			return "external", nil
		}
		return "loaded", nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 113 { // launchctl: service not found
		return "unknown", err
	}
	if present {
		return "unloaded", nil
	}
	return "absent", nil
}

// A managed job used to take its label from the PF anchor. Consider the
// original default even if the configuration was already edited by hand.
func watchJobs(anchor, config string) []watchJob {
	jobs := []watchJob{newWatchJob(identity.Watch, config)}
	if anchor != "" && anchor != identity.Watch && anchor != identity.LegacyGuard {
		jobs = append(jobs, newWatchJob(anchor, config))
	}
	return append(jobs, newWatchJob(identity.LegacyGuard, config))
}

// WatchServiceStatus is independent of PF health, including during a pause.
func (Driver) WatchServiceStatus(ctx context.Context, cfg policy.LoadedConfig) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	watch, _ := inspectWatchJobs(ctx, watchJobs(cfg.MacOS.Anchor, cfg.Path))
	return watch.state
}

// Stage on the same filesystem. Link publishes the complete file only if
// nobody has claimed the destination since the initial check.
func (j watchJob) publish() (os.FileInfo, error) {
	dir, err := os.MkdirTemp(filepath.Dir(j.path), ".clatch-watch-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(dir)
	src := filepath.Join(dir, "job.plist")
	if err := system.WriteAtomic(src, j.plist, 0644); err != nil {
		return nil, err
	}
	defer os.Remove(src)
	info, err := os.Lstat(src)
	if err != nil {
		return nil, err
	}
	if err := os.Link(src, j.path); err != nil {
		return nil, err
	}
	return info, nil
}

// launchd may still be stopping the previous process after accepting bootout.
// Do not publish a second job until the original registration disappears.
func (j watchJob) waitForBootout(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		state, err := j.state(ctx)
		if err != nil {
			return err
		}
		switch state {
		case "unloaded":
			return nil
		case "loaded":
			select {
			case <-ctx.Done():
				return fmt.Errorf("waiting for LaunchDaemon %s to unload: %w", j.label, ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		default:
			return fmt.Errorf("LaunchDaemon %s changed during bootout (%s)", j.label, state)
		}
	}
}

func (j watchJob) set(ctx context.Context, enable bool) error {
	state, err := j.state(ctx)
	if err != nil {
		return err
	}
	if state == "external" {
		return fmt.Errorf("refusing to change an externally managed LaunchDaemon: %s", j.label)
	}
	if !enable {
		if state == "absent" {
			return nil
		}
		if state == "loaded" {
			if err := j.run(ctx, "bootout", "system", j.path); err != nil {
				return err
			}
			if err := j.waitForBootout(ctx); err != nil {
				return err
			}
		}
		if ours, err := j.ownsPlist(); err != nil || !ours {
			return fmt.Errorf("LaunchDaemon changed during removal: %s", j.path)
		}
		return os.Remove(j.path)
	}
	if state == "loaded" {
		return nil
	}
	var published os.FileInfo
	if state == "absent" {
		published, err = j.publish()
		if err != nil {
			return err
		}
	}
	if err := j.run(ctx, "bootstrap", "system", j.path); err != nil {
		// Preserve any prior plist, and never remove a replacement or a job
		// that launchd actually loaded despite the command failing.
		if published != nil {
			if after, _ := j.state(ctx); after == "unloaded" {
				if info, statErr := os.Lstat(j.path); statErr == nil && os.SameFile(info, published) {
					return errors.Join(err, os.Remove(j.path))
				}
			}
		}
		return err
	}
	return nil
}

// A permanent installation rollback must not be undone by the next watch
// tick or boot. Pause uses the PF-only rollback path and leaves the job loaded.
func (j watchJob) stopForRollback() error {
	ours, err := j.ownsPlist()
	if errors.Is(err, os.ErrNotExist) || (err == nil && !ours) {
		return nil
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), system.DefaultCommandTimeout)
	defer cancel()
	return j.set(ctx, false)
}

// Rollback and uninstall must stop every managed instance, even if an
// interrupted upgrade left two jobs. Never remove a manually rendered plist.
func stopManagedWatches(anchor, cfgPath string) error {
	for _, j := range watchJobs(anchor, cfgPath) {
		if err := j.stopForRollback(); err != nil {
			return fmt.Errorf("stop %s: %w", j.label, err)
		}
	}
	return nil
}

// SetWatchService changes startup and supervision only. Stopping the job
// must never flush the active rules, clear a pause or uninstall the reader.
func SetWatchService(enable bool) (string, error) {
	if err := requireRoot("manage the Clatch LaunchDaemon"); err != nil {
		return "", err
	}
	const path = policy.DefaultConfigPath
	cfg, err := policy.ReadMacOSConfig(path)
	if err != nil {
		return "", err
	}
	var state string
	err = WithLock(cfg.StateDir, func() error {
		current, err := readLockedConfig(path, cfg)
		if err != nil {
			return err
		}
		if enable {
			if err := checkWatchInstall(current); err != nil {
				return err
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), system.DefaultCommandTimeout)
		defer cancel()
		state, err = setWatchJobs(ctx, watchJobs(current.Anchor, path), enable)
		return err
	})
	return state, err
}

func setWatchJobs(ctx context.Context, jobs []watchJob, enable bool) (string, error) {
	watch, err := inspectWatchJobs(ctx, jobs)
	if err != nil {
		return watch.state, err
	}
	// Keep the original label until an explicit identity migration. Never
	// start a second job just because the new label is available.
	if err := watch.job.set(ctx, enable); err != nil {
		return "", err
	}
	after, err := inspectWatchJobs(ctx, jobs)
	if err != nil {
		return after.state, err
	}
	if (enable && after.state != "loaded") || (!enable && after.state != "absent") {
		return after.state, fmt.Errorf("unexpected LaunchDaemon state after change: %s", after.state)
	}
	return after.state, nil
}

func checkWatchPaths() error {
	// A root job must not execute a user-replaceable CLI at the next boot.
	for _, path := range []string{"/usr/local", "/usr/local/bin", watchBinary, policy.DefaultConfigDir, policy.DefaultConfigPath, "/Library", launchDaemonDir} {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode()&(os.ModeSymlink|022) != 0 {
			return fmt.Errorf("unsafe path for the Clatch LaunchDaemon: %s", path)
		}
		if path == watchBinary && (!info.Mode().IsRegular() || info.Mode()&0111 == 0) {
			return fmt.Errorf("missing executable: %s", path)
		}
	}
	return nil
}

func checkWatchInstall(cfg policy.MacOSConfig) error {
	if err := checkWatchPaths(); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(cfg.StateDir, pendingFileName)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("confirm the pending installation before enabling automatic repair")
	}
	insp, err := pause.Inspect(pause.LocationsFor(policy.ModeMacOS, policy.DefaultConfigPath, cfg.StateDir), time.Now())
	if err != nil {
		return err
	}
	if insp.Active || insp.Expired {
		return errors.New("resume protection before enabling automatic repair")
	}
	v, err := verifyConfig(policy.DefaultConfigPath, cfg, true)
	if err != nil {
		return err
	}
	if !v.Passed {
		return errors.New("verify protection before enabling automatic repair")
	}
	return nil
}
