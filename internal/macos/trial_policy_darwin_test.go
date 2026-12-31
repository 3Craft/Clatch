//go:build darwin

package macos

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func TestTrialPolicyReplacementAndRollback(t *testing.T) {
	for _, tc := range []string{"replace", "clear CN", "import CN", "stale policy", "changed backup", "bad checksum"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "policy.json")
			old := trialPolicy{Source: []byte(`{"schema":1,"networks":["9.9.9.9/32"],"metadata":{"macos_followed_nodes":{"node.example.org":["8.8.8.8"]}}}`)}
			if tc == "clear CN" {
				old.GeoIP = []byte(`{"schema":1,"codes":["CN"],"networks":["9.9.9.9/32"]}`)
			}
			if err := old.write(path); err != nil {
				t.Fatal(err)
			}
			cfg := policy.MacOSConfig{Schema: 1, Platform: "macos", Anchor: identity.Guard, Policy: path, StateDir: dir}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			changes := TrialChanges{Reset: true, ServerIPs: []string{"1.1.1.1"}}
			wantCount := 1
			if tc == "import CN" || tc == "bad checksum" {
				group := []byte{10, 2, 'C', 'N'}
				for i := range 1000 {
					group = append(group, 18, 8, 10, 4, 110, byte(i>>7), byte(i*2), 0, 16, 24)
				}
				data := append(binary.AppendUvarint([]byte{10}, uint64(len(group))), group...)
				changes.GeoIPPath = filepath.Join(dir, "geoip.dat")
				changes.GeoIPSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
				if tc == "bad checksum" {
					changes.GeoIPSHA256 = strings.Repeat("0", 64)
				}
				if err := os.WriteFile(changes.GeoIPPath, data, 0600); err != nil {
					t.Fatal(err)
				}
				wantCount = 1001
			}
			b, err := replaceTrialPolicy(&cfg, changes)
			check := func(want trialPolicy) {
				t.Helper()
				p, err := readTrialPolicy(path)
				if err != nil || p.digest() != want.digest() {
					t.Fatal("unexpected trial policy", err)
				}
			}
			if tc == "bad checksum" {
				if err == nil {
					t.Fatal("accepted modified dataset")
				}
				check(old)
				return
			}
			if err != nil || b == nil || len(cfg.FollowedNodes) != 0 || cfg.DirectCount() != wantCount {
				t.Fatal("replacement", err, cfg.DirectCount())
			}
			current, err := readTrialPolicy(path)
			if err != nil || (current.GeoIP != nil) != (tc == "import CN") {
				t.Fatal("unexpected CN state", err)
			}
			if tc == "import CN" {
				if err := policy.ImportTrialCNLocked(path, changes.GeoIPPath, changes.GeoIPSHA256, []string{"8.8.4.4"}); err == nil {
					t.Fatal("import over managed dataset")
				}
				check(current)
			}
			p := PendingInstall{Nonce: "reset", ConfigPath: policy.DefaultConfigPath, Anchor: identity.Guard, Backup: b}
			if err := system.WriteJSONAtomic(filepath.Join(dir, pendingFileName), p, 0600); err != nil {
				t.Fatal(err)
			}
			if err := runWatchdogLocked(p.ConfigPath, dir, "old", func(string) error { t.Fatal("stale timer"); return nil }); err != nil {
				t.Fatal(err)
			}
			check(current)
			if tc == "stale policy" {
				current.Source = append(current.Source, '\n')
				if err := current.write(path); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "changed backup" {
				if err := current.write(filepath.Join(dir, b.Directory, "policy.json")); err != nil {
					t.Fatal(err)
				}
			}
			ran := false
			err = runWatchdogLocked(p.ConfigPath, dir, p.Nonce, func(string) error { ran = true; return nil })
			if !ran {
				t.Fatal("no watchdog rollback")
			}
			if tc == "stale policy" || tc == "changed backup" {
				if err == nil {
					t.Fatal("silently overwrote a changed policy")
				}
				check(current)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			check(old)
		})
	}
}
