package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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
		!strings.Contains(stdout.String(), `anchor "com.clatch.guard"`) {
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
