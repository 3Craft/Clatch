package cli

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLaunchDaemonWatchArguments(t *testing.T) {
	// Force watch to stop at config resolution, before any live PF access.
	missing := filepath.Join(t.TempDir(), "missing & test.json")
	for _, secs := range []string{"", "65"} {
		args := []string{"pf", "launchd", "--config", missing}
		if secs != "" {
			args = append(args, "--interval", secs)
		} else {
			secs = "3"
		}
		var out, diag bytes.Buffer
		if code := execute(args, &out, &diag); code != 0 {
			t.Fatal(diag.String())
		}
		var job struct {
			Args []string `xml:"dict>array>string"`
		}
		if err := xml.Unmarshal(out.Bytes(), &job); err != nil || len(job.Args) != 6 ||
			job.Args[1] != "watch" || job.Args[3] != missing || job.Args[4] != "--interval" || job.Args[5] != secs {
			t.Fatalf("watch arguments %q (err=%v)", job.Args, err)
		}
		out.Reset()
		if code := execute(append(job.Args[1:], "--once"), &out, &diag); code == 2 || code == 0 {
			t.Fatalf("watch should accept the flags and fail at setup: exit %d, %s", code, diag.String())
		}
	}
}

func TestLegacyWatchInterval(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	for value, valid := range map[string]bool{"3s": true, "1m5s": true, "0.5s": false, "1.5": false, "invalid": false} {
		var out, diag bytes.Buffer
		code := execute([]string{"watch", "--config", missing, "--interval", value, "--once"}, &out, &diag)
		if (code != 2) != valid || code == 0 {
			t.Fatalf("watch interval %q: exit %d, %s", value, code, diag.String())
		}
	}
}

func TestWatchInstallUsesOnlyDefaultConfig(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS install flags")
	}
	for _, sub := range []string{"enable-watch", "disable-watch", "migrate-identity"} {
		for _, options := range [][]string{{"--config", "/tmp/other.json"}, {"other.json"}, {"--trial", "30"}} {
			var out, diag bytes.Buffer
			args := append([]string{"install", sub, "--json"}, options...)
			if code := execute(args, &out, &diag); code != 2 || !strings.Contains(out.String(), "INVALID_ARGUMENTS") {
				t.Fatalf("%q: exit %d, %s %s", args, code, out.String(), diag.String())
			}
		}
	}
}

func TestMacOSCLIWorkflow(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "macos.json")
	mihomoPath := filepath.Join(dir, "clash-verge.yaml")

	mihomoYAML := `
dns:
  fake-ip-range: 198.18.0.1/16
proxies:
  - name: node-a
    type: ss
    server: 198.51.100.44
    port: 443
`
	if err := os.WriteFile(mihomoPath, []byte(mihomoYAML), 0600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	// 1. schema macos
	if code := execute([]string{"schema", "macos"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `"platform"`) {
		t.Fatalf("schema macos: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 2. init policy + init macos
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "policy", "--networks", "203.0.113.0/24", "--output", polPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init policy: code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"init", "macos", "--policy", polPath, "--proxy-config", mihomoPath, "--output", cfgPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("init macos: code=%d stderr=%q", code, stderr.String())
	}

	if data, err := os.ReadFile(cfgPath); err != nil || !bytes.Contains(data, []byte(`"anchor": "work.ontology.clatch.guard"`)) {
		t.Fatalf("new config must explicitly declare its anchor: %s (%v)", data, err)
	}

	// 3. config check
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"config", "check", "--config", cfgPath}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "Configuration is valid") {
		t.Fatalf("config check macos: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 4. pf render (anchor + main)
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"pf", "render", cfgPath, "--tun", "utun1024"}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), `pass quick on utun1024 all keep state (if-bound) label "allow_tun"`) ||
		!strings.Contains(stdout.String(), `block drop out log quick inet all label "deny_destination"`) {
		t.Fatalf("pf render: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"pf", "render", cfgPath, "--main"}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), `anchor "work.ontology.clatch.guard"`) {
		t.Fatalf("pf render --main: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"pf", "launchd", cfgPath, "--sync-mihomo"}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "<key>KeepAlive</key>") || !strings.Contains(stdout.String(), "--sync-mihomo") {
		t.Fatalf("pf launchd: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 5. explain offline (direct vs blocked vs LAN)
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"explain", "203.0.113.9", "--config", cfgPath, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("explain direct: code=%d stderr=%q", code, stderr.String())
	}
	var exp explainReport
	if err := json.Unmarshal(stdout.Bytes(), &exp); err != nil || exp.Mode != "macos" || exp.Verdict.Decision != "allow_direct" {
		t.Fatalf("unexpected explain direct: %s (err=%v)", stdout.String(), err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"explain", "1.1.1.1", "--config", cfgPath, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("explain blocked: code=%d stderr=%q", code, stderr.String())
	}
	if err := json.Unmarshal(stdout.Bytes(), &exp); err != nil || exp.Verdict.AllowedDirect {
		t.Fatalf("expected 1.1.1.1 blocked, got %s", stdout.String())
	}

	// 6. whitelist import --from-mihomo preview (dry run)
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"whitelist", "import", "--config", cfgPath, "--from-mihomo", mihomoPath}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "198.51.100.44/32") || !strings.Contains(stdout.String(), "preview (dry run)") {
		t.Fatalf("whitelist import --from-mihomo: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 7. On macOS, install plan and uninstall preview work cleanly without root.
	if runtime.GOOS == "darwin" {
		stdout.Reset()
		stderr.Reset()
		if code := execute([]string{"install", "plan", "--config", cfgPath, "--json"}, &stdout, &stderr); code != 0 {
			t.Fatalf("macos install plan: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		var plan map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil || plan["syntax_valid"] != true || plan["guard_mode"] != "pf-single-layer" {
			t.Fatalf("unexpected install plan output: %s", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := execute([]string{"uninstall", "--config", cfgPath}, &stdout, &stderr); code != 0 ||
			!strings.Contains(stdout.String(), "uninstall preview (dry run)") {
			t.Fatalf("macos uninstall dry run: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := execute([]string{"doctor", "--config", cfgPath}, &stdout, &stderr); code != 0 ||
			!strings.Contains(stdout.String(), "Clatch doctor: PASSED") {
			t.Fatalf("macos doctor: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	}
}

func TestMacOSIdentityDefaults(t *testing.T) {
	for _, tc := range []struct{ cmd, flag, want string }{
		{"init", "--anchor", "work.ontology.clatch.guard"},
		{"pf", "--label", "work.ontology.clatch.watch"},
	} {
		var got string
		for _, flag := range commandIndex[tc.cmd].Flags {
			if flag.Name == tc.flag {
				got = flag.Default
			}
		}
		if got != tc.want {
			t.Errorf("%s %s default = %q, want %q", tc.cmd, tc.flag, got, tc.want)
		}
	}
	for _, label := range []string{"", "lab.custom"} {
		var out, diag bytes.Buffer
		args := []string{"pf", "launchd", "--json"}
		if label != "" {
			args = append(args, "--label", label)
		} else {
			label = "work.ontology.clatch.watch"
		}
		code := execute(args, &out, &diag)
		var r struct{ Label, Plist string }
		if code != 0 || json.Unmarshal(out.Bytes(), &r) != nil || r.Label != label || !strings.Contains(r.Plist, "<string>"+label+"</string>") {
			t.Fatalf("%v: got %s %s", args, &out, &diag)
		}
	}
}

// Resolve a missing config inside a temporary directory after flag parsing.
// None of these invocations may access a live PF installation.
func TestMacOSTrialGuardFlags(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS install flags")
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	for _, tc := range []struct {
		args string
		exit int
	}{
		{"apply --trial 600 --require-inactive", 1},
		{"apply --expect-plan " + strings.Repeat("a", 64), 1},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --add-server-ips 1.1.1.1,8.8.8.8", 1},
		{"apply --add-server-ips 1.1.1.1", 2},
		{"apply --reset-policy", 2},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --reset-policy", 2},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --add-geoip-cn /tmp/data", 2},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --geoip-sha256 " + strings.Repeat("a", 64), 2},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --add-geoip-cn /tmp/data --geoip-sha256 " + strings.Repeat("a", 64), 1},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --add-server-ips 198.18.0.1", 2},
		{"apply --require-inactive --expect-plan " + strings.Repeat("a", 64) + " --add-server-ips 1.1.1.1 --trial 0", 2},
		{"apply --expect-plan=", 2},
		{"apply --expect-plan not-a-digest", 2},
		{"confirm --pending-until 2099-01-02T03:04:05Z", 1},
		{"rollback --pending-until 2099-01-02T03:04:05Z", 1},
		{"rollback --pending-until=", 2},
		{"confirm --pending-until now", 2},
		{"apply --pending-until 2099-01-02T03:04:05Z", 2},
		{"rollback --require-inactive", 2},
	} {
		args := append([]string{"install"}, strings.Fields(tc.args)...)
		args = append(args, "--config", missing, "--json")
		var out, diag bytes.Buffer
		if code := execute(args, &out, &diag); code != tc.exit {
			t.Fatalf("%q: exit=%d out=%s err=%s", args, code, out.String(), diag.String())
		}
	}
}
