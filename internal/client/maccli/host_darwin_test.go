package maccli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func TestTouchIDPolicy(t *testing.T) {
	const include = "auth   include   sudo_local\n"
	const tid = "auth\tsufficient pam_tid.so # Touch ID\n"
	for _, tc := range []struct {
		main, local string
		want        bool
	}{
		{tid, "", true},
		{include, tid, true},
		{include, "  #" + tid, false},
		{"#" + include, tid, false},
		{include, include, false},
		{include, "auth sufficient pam_tid.so.fake", false},
		{"auth sufficient pam_smartcard.so", tid, false},
	} {
		if hasTouchID(tc.main, tc.local) != tc.want {
			t.Errorf("unexpected PAM detection for %q, %q", tc.main, tc.local)
		}
	}
}

func TestTouchIDTransport(t *testing.T) {
	const script = "printf 'report'"
	cmd := touchIDCommand(t.Context(), script)
	want := []string{"/usr/bin/sudo", "-k", "-S", "-p", "", "-u", "root", "--", "/bin/sh", "-c", "echo clatch.authorized\n" + script}
	if cmd.Path != want[0] || !slices.Equal(cmd.Args, want) || cmd.Stdin != nil {
		t.Fatalf("unexpected sudo invocation: %q", cmd.Args)
	}
	// Exercise the shell marker and error mapping without invoking sudo.
	for _, tc := range []struct{ script, data, failure string }{
		{cmd.Args[len(cmd.Args)-1], "report", ""},
		{"echo clatch.authorized\necho 'Missing CLI' >&2; exit 1", "", "Missing CLI"},
		{"echo 'denied' >&2; exit 1", "", client.ErrTouchID.Error()},
		{"echo report", "", "missing Clatch authorization marker"},
	} {
		data, err := touchIDResult(exec.CommandContext(t.Context(), "/bin/sh", "-c", tc.script).Output())
		if string(data) != tc.data || (tc.failure == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.failure) {
			t.Errorf("script %q returned %q, %v", tc.script, data, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := runTouchID(ctx, script); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}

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
	if _, err := host.authorized(t.Context(), request{action: "refresh-geoip", geoIPPath: "/tmp/clatch-geoip-v2fly-42", sha256: strings.Repeat("a", 64), stateSHA256: strings.Repeat("b", 64)}); err != nil {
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
		Action: "add", Applied: true, TotalNetworks: count,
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
	out, err := host.authorized(t.Context(), request{action: "add", cidr: networks[0]})
	if err != nil {
		t.Fatal(err)
	}
	list, err := decodeWhitelist(out, "add")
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

// Exercise the first-run gate in a private tree with a non-privileged fake
// CLI. A missing flag or pre-existing file must stop before either init.
func TestTrialScriptPreventsPartialSetup(t *testing.T) {
	script, err := (request{action: "start-trial", proxyIPs: []string{"192.0.2.9"}}).command()
	if err != nil {
		t.Fatal(err)
	}
	script = strings.ReplaceAll(script, "/etc/clatch", "${base}/clatch")
	script = strings.ReplaceAll(script, `$(/usr/bin/stat -f %u "$dir")`, "0")
	const fakeCLI = `#!/bin/sh
if [ "$*" = "help --json" ]; then
  printf '%s' "$helpJSON"
  exit
fi
echo "$*" >> "$base/events"
if [ "$1 $2" = "install plan" ]; then
  if [ "$fail" = yes ]; then exit 1; fi
  echo '{"plan_sha256":"` + planDigest + `"}'
  exit
fi
if [ "$1" = "status" ]; then echo 'status report'; else echo 'private'; fi
`
	for _, scenario := range []string{"ok", "old", "config", "policy", "failed-plan"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			cli := filepath.Join(base, "cli")
			if err := os.WriteFile(cli, []byte(fakeCLI), 0700); err != nil {
				t.Fatal(err)
			}
			if scenario == "config" || scenario == "policy" {
				if err := os.Mkdir(filepath.Join(base, "clatch"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, "clatch", scenario+".json"), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			help := `["--require-inactive","--pending-until","--expect-plan"]`
			if scenario == "old" {
				help = `["--trial"]`
			}
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "set -eu\n"+script)
			cmd.Env = []string{"cli=" + cli, "base=" + base, "helpJSON=" + help}
			if scenario == "failed-plan" {
				cmd.Env = append(cmd.Env, "fail=yes")
			}
			out, err := cmd.Output()
			if (err == nil) != (scenario == "ok") || err == nil && string(out) != "status report\n" {
				t.Fatalf("trial: %s, %v", out, err)
			}
			events, _ := os.ReadFile(filepath.Join(base, "events"))
			got := string(events)
			switch scenario {
			case "ok":
				if strings.Contains(got, "--force") || !strings.Contains(got, "init policy --networks 192.0.2.9/32") ||
					!strings.Contains(got, "install plan --json\ninstall apply --trial 600 --require-inactive --expect-plan "+planDigest+" --json\nstatus --json\n") {
					t.Fatal(got)
				}
			case "failed-plan":
				if !strings.HasSuffix(got, "install plan --json\n") {
					t.Fatal(got)
				}
			default:
				if len(events) != 0 {
					t.Fatalf("attempted to overwrite configuration: %s", got)
				}
			}
		})
	}
}

func TestDiscoverFreshClashProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	profile := "proxies:\n  - {name: Tokyo, server: 1.1.1.1, password: private}\n  - {name: Fake, server: 198.18.0.8}\n  - {name: Domain, server: node.example.org}\n"
	if err := os.WriteFile(filepath.Join(dir, "clash-verge.yaml"), []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	h := &Host{run: func(_ context.Context, script, path string, args ...string) ([]byte, error) {
		if path != "/bin/ps" {
			t.Fatal("unexpected command", path)
		}
		return nil, nil
	}}
	report := h.DiscoverLocalNodes(t.Context())
	if len(report.Sources) != 1 || len(report.Sources[0].Nodes) != 2 || report.Sources[0].Nodes[0].Host != "1.1.1.1" || report.Sources[0].Nodes[1].Host != "node.example.org" || strings.Contains(string(encode(t, report)), "private") {
		t.Fatal(report)
	}
}
