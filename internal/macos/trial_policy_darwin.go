//go:build darwin

package macos

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// A new selection replaces only the direct policy, including its managed
// GeoIP snapshot. Never remove the host config, PF files or service settings.
type trialPolicy struct{ Source, GeoIP []byte }

func readTrialPolicy(path string) (trialPolicy, error) {
	read := func(name string) ([]byte, error) {
		info, err := os.Lstat(name)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("not a regular trial policy file")
		}
		return os.ReadFile(name)
	}
	source, err := read(path)
	if err != nil {
		return trialPolicy{}, err
	}
	state, err := read(policy.GeoIPStatePath(path))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return trialPolicy{}, err
	}
	return trialPolicy{Source: source, GeoIP: state}, nil
}

func (p trialPolicy) digest() string {
	return fmt.Sprintf("%x:%t:%x", sha256.Sum256(p.Source), p.GeoIP != nil, sha256.Sum256(p.GeoIP))
}

func (p trialPolicy) write(path string) error {
	if err := system.WriteAtomic(path, p.Source, 0600); err != nil {
		return err
	}
	state := policy.GeoIPStatePath(path)
	if p.GeoIP != nil {
		return system.WriteAtomic(state, p.GeoIP, 0600)
	}
	if err := os.Remove(state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Stage in the private state directory, check the candidate and save a
// backup before changing either file. Caller owns both locks.
func replaceTrialPolicy(cfg *policy.MacOSConfig, changes TrialChanges) (*TrialBackup, error) {
	before, err := readTrialPolicy(cfg.Policy)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(cfg.StateDir, "before-setup-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, "candidate.json")
	var nets []string
	for _, ip := range changes.ServerIPs {
		nets = append(nets, ip+"/32")
	}
	if err := system.WriteJSONAtomic(path, policy.Source{Schema: 1, Networks: nets}, 0600); err != nil {
		return nil, err
	}
	if changes.GeoIPPath != "" {
		if err := policy.ImportTrialCNLocked(path, changes.GeoIPPath, changes.GeoIPSHA256, nil); err != nil {
			return nil, err
		}
	}
	candidate := *cfg
	candidate.Policy = path
	if err := candidate.Validate(); err != nil {
		return nil, err
	}
	next, err := readTrialPolicy(path)
	if err != nil {
		return nil, err
	}
	if err := before.write(filepath.Join(dir, "policy.json")); err != nil {
		return nil, err
	}
	keep = true
	_ = os.Remove(path)
	_ = os.Remove(policy.GeoIPStatePath(path))
	if err := next.write(cfg.Policy); err != nil {
		return nil, errors.Join(err, before.write(cfg.Policy))
	}
	candidate.Policy = cfg.Policy
	*cfg = candidate
	return &TrialBackup{Policy: cfg.Policy, Directory: filepath.Base(dir), Before: before.digest(), After: next.digest()}, nil
}

func (b *TrialBackup) restore(stateDir string) error {
	if b == nil {
		return nil
	}
	if !filepath.IsAbs(b.Policy) || filepath.Base(b.Directory) != b.Directory || !strings.HasPrefix(b.Directory, "before-setup-") {
		return errors.New("invalid trial backup")
	}
	current, err := readTrialPolicy(b.Policy)
	if err != nil {
		return err
	}
	if current.digest() != b.After {
		return errors.New("trial policy changed, original backup retained")
	}
	old, err := readTrialPolicy(filepath.Join(stateDir, b.Directory, "policy.json"))
	if err != nil {
		return err
	}
	if old.digest() != b.Before {
		return errors.New("trial backup changed")
	}
	if err := old.write(b.Policy); err != nil {
		return errors.Join(err, current.write(b.Policy))
	}
	return nil
}

// A reset rollback also edits policy. Never wait for the policy lock while
// holding the PF lock. Recheck the pending record under both locks.
func withRollbackLocks(stateDir string, fn func() error) error {
	for {
		p, _, err := pendingForRollback(stateDir)
		if err != nil {
			return err
		}
		var locked string
		if p.Backup != nil {
			if !filepath.IsAbs(p.Backup.Policy) || filepath.Clean(p.Backup.Policy) != p.Backup.Policy {
				return errors.New("invalid backup policy path")
			}
			locked = p.Backup.Policy
		}
		retry := false
		action := func() error {
			return WithLock(stateDir, func() error {
				now, _, err := pendingForRollback(stateDir)
				if err != nil {
					return err
				}
				if now.Backup != nil && now.Backup.Policy != locked {
					retry = true
					return nil
				}
				return fn()
			})
		}
		if locked != "" {
			err = system.WithLock(locked+".lock", action)
		} else {
			err = action()
		}
		if !retry {
			return err
		}
	}
}
