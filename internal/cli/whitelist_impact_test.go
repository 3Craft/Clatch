package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestWhitelistRevocationDryRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	cfg := filepath.Join(dir, "config.json")
	data := `{"schema":1,"networks":["1.1.1.0/24","9.9.9.0/24"],"metadata":{"macos_followed_nodes":{"one.example.org":["1.1.1.1","8.8.8.8","8.8.8.9","9.9.9.9"],"two.example.org":["8.8.8.9"]}}}`
	for file, raw := range map[string]string{
		path:                        data,
		cfg:                         `{"schema":1,"platform":"macos","policy":` + strconv.Quote(path) + `}`,
		policy.GeoIPStatePath(path): `{"schema":1,"codes":["CN"],"networks":["9.9.9.0/24"]}`,
	} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(action, target string, asJSON bool) string {
		t.Helper()
		args := []string{"whitelist", action, target, "--config", cfg}
		if asJSON {
			args = append(args, "--json")
		}
		var out, stderr bytes.Buffer
		if code := execute(args, &out, &stderr); code != 0 {
			t.Fatalf("%v: %d %s %s", args, code, out.String(), stderr.String())
		}
		return out.String()
	}
	for _, tt := range []struct {
		action, target    string
		revoked, retained uint64
		want              []string
	}{
		{"unfollow", "one.example.org", 1, 3, []string{"static 1.1.1.0/24", "geoip 9.9.9.0/24", "node 8.8.8.9/32 (two.example.org)", "8.8.8.8/32: 1 removed"}},
		{"remove", "1.1.1.0/24", 255, 1, []string{"node 1.1.1.1/32 (one.example.org)"}},
	} {
		raw := run(tt.action, tt.target, true)
		var got policy.DirectWhitelistResult
		if err := json.Unmarshal([]byte(raw), &got); err != nil || got.Applied || got.Impact == nil ||
			got.Impact.Revoked != tt.revoked || got.Impact.Retained != tt.retained {
			t.Fatalf("%s: %v, %s", tt.action, err, raw)
		}
		if tt.action == "unfollow" && (len(got.Removed) != 1 || got.Removed[0] != "8.8.8.8/31") {
			t.Fatalf("expected a collapsed prefix diff and per-address impact: %s", raw)
		}
		text := run(tt.action, tt.target, false)
		for _, want := range append(tt.want, "live rules not checked") {
			if !strings.Contains(text, want) {
				t.Fatalf("missing %q: %s", want, text)
			}
		}
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != data {
		t.Fatalf("preview changed the file: %s %v", after, err)
	}
}
