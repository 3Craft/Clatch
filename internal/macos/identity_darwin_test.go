package macos

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/policy"
)

func TestIdentityMigrationPlan(t *testing.T) {
	for _, tc := range []struct {
		from, label, state, to string
		change                 bool
	}{
		{identity.LegacyGuard, "", "absent", identity.Guard, true},
		{identity.LegacyGuard, identity.Watch, "loaded", identity.Guard, true},
		{identity.Guard, identity.Watch, "loaded", identity.Guard, false},
		{identity.Guard, identity.LegacyGuard, "unloaded", identity.Guard, true},
		{"lab.custom", "lab.custom", "loaded", "lab.custom", true},
		{"lab.custom", "", "absent", "lab.custom", false},
	} {
		m := watchMigration{job: watchJob{label: tc.label}, state: tc.state}
		got := migrationReport(policy.MacOSConfig{Anchor: tc.from}, m)
		if got.Config != policy.DefaultConfigPath || got.FromAnchor != tc.from || got.ToAnchor != tc.to || got.ChangesNeeded != tc.change || got.Applied {
			t.Errorf("%+v: got %+v", tc, got)
		}
	}
}

func TestMigrationKeepsConfigFields(t *testing.T) {
	for _, part := range []string{"", `"anchor":"com.clatch.guard",`, `"anchor":"",`, `"Anchor":null,`} {
		input := []byte("{" + part + `"schema":1,"platform":"macos","allow_awdl":true,"log_denied":false,"tun":{"device":"utun9"},"policy":"/etc/clatch/custom.json"}`)
		output, err := migratedConfig(input)
		if err != nil {
			t.Fatal(err)
		}
		var before, after map[string]any
		if json.Unmarshal(input, &before) != nil || json.Unmarshal(output, &after) != nil {
			t.Fatal("invalid JSON")
		}
		delete(before, "Anchor")
		before["anchor"] = identity.Guard
		if !reflect.DeepEqual(before, after) {
			t.Errorf("unexpected change: %s", output)
		}
	}
	for _, bad := range []string{`{"anchor":"custom"}`, `{"ANChor":"custom","anchor":"com.clatch.guard"}`, `{"anchor":123}`, "null", "{"} {
		if _, err := migratedConfig([]byte(bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestMigrationTargetAllowsRetryOnlyWhenEmpty(t *testing.T) {
	for _, busy := range []string{"absent", "empty", "-sr", "-sn", "-s Tables", "-s Anchors", "failed"} {
		t.Run(busy, func(t *testing.T) {
			err := checkAnchorTarget(func(stdin string, args ...string) (string, error) {
				if stdin != "" {
					t.Fatal("unexpected modification")
				}
				key := strings.Join(args, " ")
				if key == "-s Anchors" {
					if busy == "absent" {
						return "  " + identity.Guard + ".other\n", nil
					}
					return "  com.apple\n  " + identity.Guard + "\n", nil
				}
				if !strings.HasPrefix(key, "-a "+identity.Guard+" ") || busy == "absent" {
					t.Fatalf("unexpected query %s", key)
				}
				if busy == "failed" {
					return "", errors.New("unable to inspect anchor")
				}
				if key == "-a "+identity.Guard+" "+busy {
					return "foreign entry\n", nil
				}
				return "", nil
			})
			if (err == nil) != (busy == "absent" || busy == "empty") {
				t.Fatalf("%s: %v", busy, err)
			}
		})
	}
}

func TestRestoreOnlyWrittenMigrationFiles(t *testing.T) {
	dir := t.TempDir()
	m := anchorMigration{written: 2}
	for _, name := range []string{"anchor", "main", "config"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("changed"), 0644); err != nil {
			t.Fatal(err)
		}
		m.files = append(m.files, migrationFile{path: path, before: []byte("prior " + name), mode: 0600})
	}
	if err := m.restore(); err != nil {
		t.Fatal(err)
	}
	for i, file := range m.files {
		data, err := os.ReadFile(file.path)
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			if string(data) != "changed" {
				t.Fatal("rewrote untouched config")
			}
			continue
		}
		info, err := os.Stat(file.path)
		if err != nil || info.Mode().Perm() != 0600 || string(data) != string(file.before) {
			t.Fatalf("failed to restore %s: %v", file.path, err)
		}
	}
}
