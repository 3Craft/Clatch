package maccli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

// Compile the AppleScript without executing it. Never prompt for credentials.
func TestCompileAuthorizationScript(t *testing.T) {
	host := &Host{run: func(ctx context.Context, script, path string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "/usr/bin/osacompile", "-o", filepath.Join(t.TempDir(), "test.scpt"), "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("compile AppleScript: %v: %s", err, out)
		}
		return fixture(t, "status"), nil
	}}
	if _, err := host.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Test the transport beyond the current policy limit, including the duplicate
// host_entries array. Use only a non-privileged read of a synthetic file.
func TestLargeWhitelistTransport(t *testing.T) {
	const count = 50_000
	networks := make([]string, count)
	for i := range networks {
		networks[i] = fmt.Sprintf("10.%d.%d.1/32", i/256, i%256)
	}
	data, err := json.MarshalIndent(policy.DirectWhitelistResult{
		Action: "show", Unchanged: true, TotalNetworks: count,
		HostEntries: networks, Networks: networks,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "whitelist.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	const script = `on run argv
  return do shell script "/bin/cat " & quoted form of item 1 of argv without altering line endings
end run`
	host := &Host{run: func(ctx context.Context, _, command string, args ...string) ([]byte, error) {
		out, err := system.CommandStdoutContext(ctx, script, command, append(args, file)...)
		if err == nil && !bytes.Equal(bytes.TrimSpace(out), data) {
			t.Fatalf("changed JSON: expected %d bytes, received %d", len(data), len(out))
		}
		return out, err
	}}
	list, err := host.List(t.Context())
	if err != nil || !slices.Equal(list.Networks, networks) {
		t.Fatalf("read %d entries, want %d: %v", len(list.Networks), count, err)
	}
	t.Logf("received %d bytes for %d networks", len(data), len(networks))
}

// Exercise the actual shell and plutil on a private, unprivileged fixture.
// The fake CLI is never given an action and no system file is modified.
func TestTrustAndVersionGate(t *testing.T) {
	dir := t.TempDir()
	cli := filepath.Join(dir, "clatch")
	if err := os.WriteFile(cli, []byte("#!/bin/sh\n[ \"$*\" = 'version --json' ] || exit 10\nprintf '%s' \"$RESULT\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	const id = `owner=$(/usr/bin/stat -f %u "$p")`
	script := strings.ReplaceAll(preflight, "/usr/local/bin/clatch", cli)
	script = strings.Replace(script, "/usr/local /usr/local/bin ", "", 1)
	script = strings.Replace(script, id, "owner=0", 1)
	if strings.Contains(script, "/usr/local") {
		t.Fatal("fixture must never invoke the installed CLI")
	}
	for _, tc := range []struct {
		name, version string
		mode          os.FileMode
		pass          bool
	}{
		{"supported", `{"cli_schema_version":1}`, 0700, true},
		{"old", `{"cli_schema_version":0}`, 0700, false},
		{"new", `{"cli_schema_version":2}`, 0700, false},
		{"missing", `{}`, 0700, false},
		{"string", `{"cli_schema_version":"1"}`, 0700, false},
		{"writable", `{"cli_schema_version":1}`, 0720, false},
		{"not executable", `{"cli_schema_version":1}`, 0600, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(cli, tc.mode); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
			cmd.Env = []string{"RESULT=" + tc.version}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass {
				t.Fatalf("preflight: %v: %s", err, out)
			}
		})
	}
}
