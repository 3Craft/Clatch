package macos

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

type IdentityMigrationReport struct {
	Config        string `json:"config"`
	FromAnchor    string `json:"from_anchor"`
	ToAnchor      string `json:"to_anchor"`
	Watch         string `json:"watch"`
	ChangesNeeded bool   `json:"changes_needed"`
	Applied       bool   `json:"applied"`
}

// MigrateIdentity never opts a host into watch or changes its PF enable token.
// Preview takes no locks, since even an advisory lock may create a file.
func MigrateIdentity(apply bool) (IdentityMigrationReport, error) {
	var report IdentityMigrationReport
	if err := requireRoot("inspect the macOS guard migration"); err != nil {
		return report, err
	}
	const path = policy.DefaultConfigPath
	initial, err := policy.ReadMacOSConfig(path)
	if err != nil {
		return report, err
	}
	if !apply {
		return migrateIdentity(initial, false)
	}
	// Direct policy writers acquire these locks in this order as well.
	err = system.WithLock(initial.Policy+".lock", func() error {
		return WithLock(initial.StateDir, func() error {
			cfg, err := readLockedConfig(path, initial)
			if err != nil {
				return err
			}
			if cfg.Policy != initial.Policy {
				return errors.New("policy path changed during migration")
			}
			report, err = migrateIdentity(cfg, true)
			return err
		})
	})
	return report, err
}

func migrationReport(cfg policy.MacOSConfig, watch watchMigration) IdentityMigrationReport {
	to := cfg.Anchor
	if to == identity.LegacyGuard {
		to = identity.Guard
	}
	return IdentityMigrationReport{
		Config: policy.DefaultConfigPath, FromAnchor: cfg.Anchor, ToAnchor: to,
		Watch: watch.description(), ChangesNeeded: cfg.Anchor != to || watch.needsRename(),
	}
}

func migrateIdentity(cfg policy.MacOSConfig, apply bool) (IdentityMigrationReport, error) {
	const path = policy.DefaultConfigPath
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	watch, err := inspectWatchMigration(ctx, cfg.Anchor, path)
	if err != nil {
		return IdentityMigrationReport{}, err
	}
	report := migrationReport(cfg, watch)
	if !report.ChangesNeeded {
		return report, nil
	}
	if _, err := os.Lstat(filepath.Join(cfg.StateDir, pendingFileName)); !errors.Is(err, os.ErrNotExist) {
		return report, errors.New("confirm the pending installation before migrating")
	}
	insp, err := pause.Inspect(pause.LocationsFor(policy.ModeMacOS, path, cfg.StateDir), time.Now())
	if err != nil {
		return report, err
	}
	if insp.Active || insp.Expired {
		return report, errors.New("resume protection before migrating")
	}
	v, err := migrationHealth(cfg)
	if err != nil {
		return report, err
	}
	var pf *anchorMigration
	if report.FromAnchor != report.ToAnchor {
		pf, err = planAnchorMigration(cfg, v.DetectedTUNDevices)
		if err != nil {
			return report, err
		}
	}
	if !apply {
		return report, nil
	}

	// Keep the old anchor loaded until both PF and launchd have been verified.
	err = watch.stop(ctx)
	if err == nil && pf != nil {
		err = pf.switchAnchor()
	}
	if err == nil {
		err = watch.start(ctx)
	}
	if err == nil && pf != nil {
		err = removeDetachedAnchor(identity.LegacyGuard)
	}
	if err != nil {
		var rollback error
		if pf != nil {
			rollback = pf.restore()
		}
		recovery, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		rollback = errors.Join(rollback, watch.restore(recovery))
		if rollback != nil {
			return report, errors.Join(err, fmt.Errorf("incomplete migration recovery: %w", rollback))
		}
		return report, fmt.Errorf("migration stopped, original installation retained: %w", err)
	}
	report.Applied = true
	return report, nil
}

func migrationHealth(cfg policy.MacOSConfig) (VerifyReport, error) {
	v, err := verifyConfig(policy.DefaultConfigPath, cfg, true)
	if err == nil && !v.Passed {
		err = fmt.Errorf("guard verification failed: %s", strings.Join(v.Issues, ", "))
	}
	return v, err
}

type migrationFile struct {
	path          string
	mode          os.FileMode
	before, after []byte
}

func readMigrationFile(path string) (migrationFile, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return migrationFile{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&022 != 0 {
		return migrationFile{}, fmt.Errorf("unsafe guard file: %s", path)
	}
	data, err := os.ReadFile(path)
	return migrationFile{path: path, mode: info.Mode().Perm(), before: data}, err
}

// Preserve existing values (including omitted defaults) instead of persisting
// the normalized policy, detected interfaces or derived runtime settings.
func migratedConfig(data []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, errors.New("missing configuration")
	}
	for key, raw := range fields {
		if !strings.EqualFold(key, "anchor") {
			continue
		}
		var old string
		if err := json.Unmarshal(raw, &old); err != nil || (old != "" && old != identity.LegacyGuard) {
			return nil, errors.New("refusing to overwrite a custom anchor")
		}
		delete(fields, key)
	}
	fields["anchor"], _ = json.Marshal(identity.Guard)
	next, err := json.MarshalIndent(fields, "", "  ")
	return append(next, '\n'), err
}

type anchorMigration struct {
	cfg               policy.MacOSConfig
	files             []migrationFile
	written           int
	staged, switching bool
}

func anchorExists(anchor string) (bool, error) {
	out, err := pfctl("", "-s", "Anchors")
	return slices.Contains(strings.Fields(out), anchor), err
}

// The kernel can retain the name of an empty anchor after its last rule
// and table are gone. Retry only if the entire detached namespace is empty.
func checkAnchorTarget(query func(string, ...string) (string, error)) error {
	out, err := query("", "-s", "Anchors")
	if err != nil || !slices.Contains(strings.Fields(out), identity.Guard) {
		return err
	}
	for _, args := range [][]string{{"-sr"}, {"-sn"}, {"-s", "Tables"}, {"-s", "Anchors"}} {
		out, err := query("", append([]string{"-a", identity.Guard}, args...)...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(out) != "" {
			return fmt.Errorf("target PF anchor %s is already in use", identity.Guard)
		}
	}
	return nil
}

func planAnchorMigration(cfg policy.MacOSConfig, tuns []string) (*anchorMigration, error) {
	if err := checkAnchorTarget(pfctl); err != nil {
		return nil, err
	}
	if err := checkMainRules(cfg.Anchor); err != nil {
		return nil, err
	}
	original, err := firewall.RenderMacOSPF(cfg, tuns, cfg.TableFile)
	if err != nil {
		return nil, err
	}
	next := cfg
	next.Anchor = identity.Guard
	rules, err := firewall.RenderMacOSPF(next, tuns, next.TableFile)
	if err != nil {
		return nil, err
	}
	m := &anchorMigration{cfg: cfg}
	for _, pair := range []struct{ path, original, replacement string }{
		{cfg.TableFile, firewall.RenderPFTable(cfg.DirectPrefixes()), ""},
		{cfg.AnchorFile, original, rules},
		{cfg.MainPF, firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile), firewall.RenderMacOSMainPF(next.Anchor, next.AnchorFile)},
	} {
		file, err := readMigrationFile(pair.path)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(file.before, []byte(pair.original)) {
			return nil, fmt.Errorf("refusing to replace non-matching PF files: %s", pair.path)
		}
		if pair.replacement != "" {
			if err := CheckPFSyntax(pair.replacement); err != nil {
				return nil, err
			}
			file.after = []byte(pair.replacement)
			m.files = append(m.files, file)
		}
	}
	config, err := readMigrationFile(policy.DefaultConfigPath)
	if err != nil {
		return nil, err
	}
	// The plan must describe the same configuration that was used for the
	// initial health check, including the policy path and state directory.
	var saved policy.MacOSConfig
	if err := policy.DecodeStrictJSON(config.before, &saved, true); err != nil {
		return nil, err
	}
	if err := saved.Validate(); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(cfg, saved) {
		return nil, errors.New("configuration changed during migration")
	}
	config.after, err = migratedConfig(config.before)
	if err != nil {
		return nil, err
	}
	m.files = append(m.files, config)
	return m, nil
}

// A main ruleset reload must not replace a user's extra filter or NAT rules.
func checkMainRules(anchor string) error {
	for _, check := range []struct {
		flag     string
		expected []string
	}{
		{"-sr", []string{`scrub-anchor "com.apple/*" all fragment reassemble`, `anchor "com.apple/*" all`, fmt.Sprintf("anchor %q all", anchor)}},
		{"-sn", []string{`nat-anchor "com.apple/*" all`, `rdr-anchor "com.apple/*" all`}},
	} {
		out, err := pfctl("", check.flag)
		if err != nil {
			return err
		}
		if !slices.Equal(parseAnchorRules(out), check.expected) {
			return errors.New("main PF rules differ from the Clatch wrapper, refusing migration")
		}
	}
	return nil
}

func (m *anchorMigration) switchAnchor() error {
	old, err := ShowAnchorRules(m.cfg.Anchor)
	if err != nil {
		return err
	}
	if err := checkAnchorTarget(pfctl); err != nil {
		return err
	}
	if err := checkMainRules(m.cfg.Anchor); err != nil {
		return err
	}
	// Compare actual kernel rules and prefixes while the old anchor is still
	// enforcing. Never reset PF, drop states, or load an unguarded wrapper.
	m.staged = true
	if err := LoadAnchor(identity.Guard, m.cfg.AnchorFile); err != nil {
		return err
	}
	rules, err := ShowAnchorRules(identity.Guard)
	if err != nil {
		return err
	}
	prefixes, err := ShowTable(identity.Guard, firewall.PFDirectTable)
	if err != nil {
		return err
	}
	if !slices.Equal(old, rules) || !prefixSlicesEqual(m.cfg.DirectPrefixes(), prefixes) {
		return errors.New("staged guard differs from active PF rules or policy")
	}
	if err := checkMainRules(m.cfg.Anchor); err != nil {
		return err
	}
	for _, file := range m.files {
		current, err := os.ReadFile(file.path)
		if err != nil {
			return err
		}
		if !bytes.Equal(file.before, current) {
			return fmt.Errorf("file changed during migration: %s", file.path)
		}
		m.written++ // a directory sync error can occur after the rename
		if err := system.WriteAtomic(file.path, file.after, file.mode); err != nil {
			return err
		}
	}
	m.switching = true
	if err := LoadMainPF(m.cfg.MainPF); err != nil {
		return err
	}
	next := m.cfg
	next.Anchor = identity.Guard
	if _, err := migrationHealth(next); err != nil {
		return err
	}
	return checkMainRules(next.Anchor)
}

func (m *anchorMigration) restore() error {
	var result error
	for i := m.written - 1; i >= 0; i-- {
		file := m.files[i]
		result = errors.Join(result, system.WriteAtomic(file.path, file.before, file.mode))
	}
	if m.switching && result == nil {
		if err := LoadMainPF(m.cfg.MainPF); err != nil {
			return err
		}
		if _, err := migrationHealth(m.cfg); err != nil {
			return err
		}
	}
	if m.staged && result == nil {
		return removeDetachedAnchor(identity.Guard)
	}
	return result
}

// Only release detached Clatch rules and their tables. A blanket PF flush
// would also discard states and could affect other anchors.
func removeDetachedAnchor(anchor string) error {
	attached, err := HasMainAnchor(anchor)
	if err != nil {
		return err
	}
	if attached {
		return fmt.Errorf("refusing to remove attached PF anchor %s", anchor)
	}
	exists, err := anchorExists(anchor)
	if err != nil || !exists {
		return err
	}
	if _, err := pfctl("", "-a", anchor, "-F", "rules"); err != nil {
		return err
	}
	exists, err = anchorExists(anchor)
	if err != nil || !exists {
		return err
	}
	out, err := pfctl("", "-a", anchor, "-s", "Tables")
	if err != nil {
		return err
	}
	for _, table := range strings.Fields(out) {
		if table == firewall.PFDirectTable || table == firewall.PFLANTable || table == firewall.PFDHCPTable {
			if _, err := pfctl("", "-a", anchor, "-t", table, "-T", "kill"); err != nil {
				return err
			}
		}
	}
	return nil
}
