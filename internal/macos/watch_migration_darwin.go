package macos

import (
	"context"
	"errors"
	"fmt"
	"os"

	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
)

// The caller holds the PF state lock across stop, PF changes and start.
// Keep the original job and its load state until the entire migration commits.
type watchMigration struct {
	jobs      []watchJob // the fixed destination is always first
	job       watchJob   // original, or the destination for a fresh installation
	state     string
	attempted bool
	published os.FileInfo
}

func inspectWatchMigration(ctx context.Context, anchor, cfgPath string) (watchMigration, error) {
	if cfgPath != policy.DefaultConfigPath {
		return watchMigration{}, fmt.Errorf("watch migration requires %s", policy.DefaultConfigPath)
	}
	jobs := watchJobs(anchor, cfgPath)
	if anchor == identity.LegacyGuard {
		// Include the post-migration anchor in conflict checks as well.
		jobs = append(jobs, newWatchJob(identity.Guard, cfgPath))
	}
	watch, err := inspectWatchJobs(ctx, jobs)
	if err == nil && watch.state != "absent" {
		err = checkWatchPaths()
	}
	return watch, err
}

func inspectWatchJobs(ctx context.Context, jobs []watchJob) (watchMigration, error) {
	m := watchMigration{jobs: jobs, job: jobs[0], state: "absent"}
	for _, j := range jobs {
		state, err := j.state(ctx)
		if err != nil {
			m.state = "unknown"
			return m, fmt.Errorf("inspect LaunchDaemon %s: %w", j.label, err)
		}
		if state == "absent" {
			continue
		}
		if state == "external" {
			m.state = "external"
			return m, fmt.Errorf("refusing to change an externally managed LaunchDaemon: %s", j.label)
		}
		if m.state != "absent" {
			m.state = "unknown"
			return m, fmt.Errorf("multiple managed watch jobs: %s and %s", m.job.label, j.label)
		}
		m.job, m.state = j, state
	}
	return m, nil
}

func (m watchMigration) needsRename() bool {
	return (m.state == "loaded" || m.state == "unloaded") && m.job.label != identity.Watch
}

func (m watchMigration) description() string {
	if m.state == "absent" {
		return "No managed watch job; leave automatic repair disabled"
	}
	if m.needsRename() {
		return fmt.Sprintf("Move managed watch job %s to %s (%s)", m.job.label, identity.Watch, m.state)
	}
	return fmt.Sprintf("Keep managed watch job %s (%s)", m.job.label, m.state)
}

func (m watchMigration) expect(ctx context.Context, job watchJob, state string) error {
	current, err := inspectWatchJobs(ctx, m.jobs)
	if err != nil {
		return err
	}
	if current.state != state || (state != "absent" && current.job.label != job.label) {
		return fmt.Errorf("watch job changed during migration: expected %s (%s), found %s (%s)",
			job.label, state, current.job.label, current.state)
	}
	return nil
}

func (m *watchMigration) stop(ctx context.Context) error {
	if err := m.expect(ctx, m.job, m.state); err != nil || m.state == "absent" {
		return err
	}
	m.attempted = true // bootout may succeed even when launchctl returns an error
	if err := m.job.set(ctx, false); err != nil {
		return err
	}
	return m.expect(ctx, m.job, "absent")
}

func (m *watchMigration) start(ctx context.Context) error {
	dest := m.jobs[0]
	if err := m.expect(ctx, dest, "absent"); err != nil || m.state == "absent" {
		return err
	}
	if !m.attempted {
		return errors.New("cannot migrate watch before stopping the original job")
	}
	info, err := dest.publish()
	if err != nil {
		return err
	}
	m.published = info
	if m.state == "loaded" {
		if err := dest.set(ctx, true); err != nil {
			return err
		}
	}
	return m.expect(ctx, dest, m.state)
}

// Restore only what this transaction changed. In particular a failed link()
// must not authorize deletion of a concurrently published destination.
func (m *watchMigration) restore(ctx context.Context) error {
	if !m.attempted {
		return nil
	}
	if m.published != nil {
		dest := m.jobs[0]
		info, err := os.Lstat(dest.path)
		if err == nil {
			if !os.SameFile(info, m.published) {
				return fmt.Errorf("watch migration destination replaced: %s", dest.path)
			}
			if err := dest.set(ctx, false); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		m.published = nil
	}
	current, err := inspectWatchJobs(ctx, m.jobs)
	if err != nil {
		return err
	}
	if current.state == "absent" {
		if _, err := m.job.publish(); err != nil {
			return err
		}
	} else if current.job.label != m.job.label {
		return fmt.Errorf("cannot restore watch job while %s exists", current.job.label)
	}
	if m.state == "loaded" {
		if err := m.job.set(ctx, true); err != nil {
			return err
		}
	}
	if err := m.expect(ctx, m.job, m.state); err != nil {
		return err
	}
	m.attempted = false
	return nil
}
