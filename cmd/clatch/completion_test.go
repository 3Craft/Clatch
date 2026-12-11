package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCompletionScriptsGeneration(t *testing.T) {
	for _, tc := range []struct {
		shell   string
		snippet string
	}{
		{"bash", "complete -F __clatch_complete clatch"},
		{"zsh", "#compdef clatch"},
		{"fish", "complete -c clatch"},
	} {
		var stdout, stderr bytes.Buffer
		if code := execute([]string{"completion", tc.shell}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
			t.Fatalf("completion %s failed: code=%d stderr=%q", tc.shell, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), tc.snippet) || !strings.Contains(stdout.String(), "__complete") {
			t.Fatalf("completion %s missing expected content:\n%s", tc.shell, stdout.String())
		}
	}

	var stdout, stderr bytes.Buffer
	if code := execute([]string{"completion", "tcsh"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected usage error code 2 for unsupported shell, got %d", code)
	}
}

func TestDynamicCompleteCommandsFlagsAndDynamicContext(t *testing.T) {
	runComp := func(args ...string) (lines []string, directive string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := execute(append([]string{"__complete"}, args...), &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("__complete %v failed: code=%d stderr=%q", args, code, stderr.String())
		}
		raw := strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n")
		if len(raw) == 0 || !strings.HasPrefix(raw[len(raw)-1], ":") {
			t.Fatalf("__complete %v missing directive line: %q", args, stdout.String())
		}
		return raw[:len(raw)-1], raw[len(raw)-1]
	}

	// 1. Top-level commands with prefix filter.
	lines, dir := runComp("st")
	if dir != ":4" {
		t.Fatalf("expected :4 directive for top-level commands, got %s", dir)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "status\t") || !strings.Contains(joined, "stats\t") {
		t.Fatalf("expected status and stats in top-level completions, got:\n%s", joined)
	}

	// 2. Subcommand completion (`init <Tab>`).
	lines, dir = runComp("init", "")
	joined = strings.Join(lines, "\n")
	if dir != ":4" || !strings.Contains(joined, "profile\t") || !strings.Contains(joined, "routed\t") {
		t.Fatalf("expected init subcommands, got dir=%s:\n%s", dir, joined)
	}

	// 3. Schema dynamic completion (`schema <Tab>`).
	lines, dir = runComp("schema", "")
	joined = strings.Join(lines, "\n")
	if dir != ":4" || !strings.Contains(joined, "install-profile\t") || !strings.Contains(joined, "routed\t") {
		t.Fatalf("expected schema names, got dir=%s:\n%s", dir, joined)
	}

	// 4. Flag name completion (`status --<Tab>`).
	lines, dir = runComp("status", "--")
	joined = strings.Join(lines, "\n")
	if dir != ":4" || !strings.Contains(joined, "--strict\t") || !strings.Contains(joined, "--format\t") {
		t.Fatalf("expected status flags, got dir=%s:\n%s", dir, joined)
	}

	// 5. Enum flag value completion (`init profile --backend <Tab>` and `--format=j<Tab>` and bash split).
	lines, dir = runComp("init", "profile", "--backend", "x")
	if dir != ":4" || len(lines) != 1 || lines[0] != "xray-core" {
		t.Fatalf("expected xray-core for --backend x, got dir=%s lines=%v", dir, lines)
	}
	lines, dir = runComp("status", "--format=j")
	if dir != ":4" || len(lines) != 1 || lines[0] != "--format=json" {
		t.Fatalf("expected --format=json for zsh/fish equals form, got dir=%s lines=%v", dir, lines)
	}
	lines, dir = runComp("status", "--format", "=", "j")
	if dir != ":4" || len(lines) != 1 || lines[0] != "json" {
		t.Fatalf("expected json for bash split equals form, got dir=%s lines=%v", dir, lines)
	}

	// 6. Path flag returns default directive (:0) so shell performs native file completion.
	lines, dir = runComp("status", "--config", "")
	if dir != ":0" || len(lines) != 0 {
		t.Fatalf("expected :0 file completion for --config, got dir=%s lines=%v", dir, lines)
	}

	// 7. Dynamic routed whitelist remove completion reads /32 host entries from policy.json.
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.json")
	cfgPath := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(policyPath, []byte(`{"schema":1,"networks":["10.0.0.0/8","198.51.100.10/32","203.0.113.42/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfgRaw := `{"schema":1,"lan_devices":["br-lan"],"lan":["192.168.100.0/24"],"uplinks":[{"network":"wan","device":"eth0"}],"policy":` + strconv.Quote(policyPath) + `}`
	if err := os.WriteFile(cfgPath, []byte(cfgRaw), 0600); err != nil {
		t.Fatal(err)
	}

	// Routed config filters whitelist actions to routed-supported ones.
	lines, dir = runComp("whitelist", "--config", cfgPath, "")
	joined = strings.Join(lines, "\n")
	if dir != ":4" || !strings.Contains(joined, "add\t") || strings.Contains(joined, "refresh\t") {
		t.Fatalf("expected routed-filtered whitelist actions, got dir=%s:\n%s", dir, joined)
	}

	// Dynamic remove candidates list /32 hosts and skip already typed entries.
	lines, dir = runComp("whitelist", "remove", "--config", cfgPath, "198.51.100.10", "")
	joined = strings.Join(lines, "\n")
	if dir != ":4" || strings.Contains(joined, "198.51.100.10/32") || !strings.Contains(joined, "203.0.113.42/32") {
		t.Fatalf("expected remaining /32 whitelist entry, got dir=%s:\n%s", dir, joined)
	}
}
