package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"clatch-gateway/internal/pause"
)

func TestClassifyErrorAllCodes(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantCode  string
		retryable bool
	}{
		{"os_permission", fmt.Errorf("wrap: %w", os.ErrPermission), "PERMISSION_DENIED", false},
		{"macos_root_phrase", errors.New("root privileges are required to modify macOS PF rules"), "PERMISSION_DENIED", false},
		{"diagnostic_root_phrase", errors.New("root is required for the restricted diagnostic account"), "PERMISSION_DENIED", false},
		{"not_found", fmt.Errorf("read: %w", os.ErrNotExist), "NOT_FOUND", false},
		{"timeout_sentinel", fmt.Errorf("probe: %w", context.DeadlineExceeded), "TIMEOUT", true},
		{"usage", usageError("bad flag"), "INVALID_ARGUMENTS", false},
		{"unsupported_linux", unsupportedPlatformError("bpf"), "UNSUPPORTED_PLATFORM", false},
		{"unsupported_macos", unsupportedPlatformFor("watch", "macOS"), "UNSUPPORTED_PLATFORM", false},
		{"guard_paused", fmt.Errorf("reload: %w", pause.ErrPaused), "GUARD_PAUSED", false},
		{"schema_unknown_field", errors.New(`json: unknown field "bogus"`), "INVALID_CONFIG_SCHEMA", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detail := classifyError(tc.err, "status")
			if detail.Code != tc.wantCode || detail.Retryable != tc.retryable {
				t.Fatalf("classifyError(%v) = %+v, want code=%s retryable=%t", tc.err, detail, tc.wantCode, tc.retryable)
			}
		})
	}
}

func TestWhitelistRefreshStateFlag(t *testing.T) {
	digest := strings.Repeat("a", 64)
	opts, err := parseUnifiedWhitelistArgs([]string{"refresh", "--geoip", "geoip.dat", "--expect-geoip-state", digest, "--apply"})
	if err != nil || opts.expectStateHash != digest || !opts.apply || len(opts.inputs) != 0 {
		t.Fatalf("unexpected refresh arguments: %+v %v", opts, err)
	}
	for _, args := range [][]string{
		{"refresh", "--expect-geoip-state="},
		{"refresh", "--expect-geoip-state", strings.Repeat("z", 64)},
		{"add", "--expect-geoip-state", digest},
	} {
		if _, err := parseUnifiedWhitelistArgs(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestHelpAndCompletionContractAlignment(t *testing.T) {
	// Ensure critical commands, subcommands, and flags remain synchronized in commandCatalog.
	requiredCmds := []string{
		"status", "health", "doctor", "explain", "stats", "guard", "config",
		"init", "schema", "completion", "install", "upgrade", "uninstall",
		"whitelist", "reload", "pause", "resume", "watch", "reconnect", "handoff", "policy", "diagnostic", "pf", "nft", "bpf", "version",
	}
	for _, name := range requiredCmds {
		if _, ok := commandIndex[name]; !ok {
			t.Fatalf("commandCatalog missing command %q", name)
		}
	}

	// Verify macOS-capable commands are not marked LinuxOnly.
	for _, name := range []string{"status", "health", "stats", "guard", "guard verify", "install", "uninstall", "whitelist", "reload", "pause", "resume"} {
		spec := commandIndex[name]
		if spec.LinuxOnly {
			t.Fatalf("command %q must not be marked linux_only now that macOS is supported", name)
		}
		if !slices.Contains(spec.Platforms, "darwin") || !slices.Contains(spec.Platforms, "linux") {
			t.Fatalf("command %q platforms = %v, want both linux and darwin", name, spec.Platforms)
		}
	}

	// Verify key flags are documented in help --json (and therefore completion).
	hasFlag := func(cmd, flag string) bool {
		for _, f := range commandIndex[cmd].Flags {
			if f.Name == flag {
				return true
			}
		}
		return false
	}
	for cmd, flags := range map[string][]string{
		"whitelist":  {"--from-mihomo", "--from-proxy", "--proxy-kind", "--resolve", "--dns", "--geoip", "--geoip-code", "--source", "--url", "--sha256", "--expect-geoip-state", "--sha256-url", "--proxy", "--max-churn", "--force"},
		"install":    {"--trial", "--config", "--profile"},
		"init":       {"--geoip-sha256", "--policy", "--from-mihomo", "--from-proxy", "--proxy-kind", "--tproxy-port", "--resolve", "--anchor", "--tun-cidr", "--expect-empty-aaaa"},
		"pf":         {"--tun", "--main", "--label", "--force", "--sync-mihomo", "--interface", "--limit"},
		"reconnect":  {"--config", "--apply", "--once"},
		"watch":      {"--interval", "--once", "--sync-mihomo", "--dns"},
		"pause":      {"--for", "--until-resume", "--persist", "--stop-capture", "--reason", "--config"},
		"resume":     {"--config", "--json", "--format"},
		"schema":     {"--list", "--json", "--format"},
		"completion": {"--json", "--format"},
		"nft":        {"--json", "--format"},
		"tproxy":     {"--json", "--format"},
	} {
		for _, f := range flags {
			if !hasFlag(cmd, f) {
				t.Fatalf("help catalog for %q missing flag %q", cmd, f)
			}
		}
	}

	// Every LinuxOnly command must declare explicit Platforms=["linux"] for consistent help --json metadata.
	for _, spec := range commandCatalog {
		if spec.LinuxOnly && !slices.Equal(spec.Platforms, []string{"linux"}) {
			t.Fatalf("command %q has LinuxOnly=true but Platforms=%v, want [linux]", spec.Name, spec.Platforms)
		}
	}
	if !commandIndex["diagnostic"].RequiresRoot {
		t.Fatal("diagnostic command must declare RequiresRoot=true")
	}

	// Verify root help lists pf and watch.
	rootHelp := renderRootHelp()
	for _, needle := range []string{"pf", "watch", "pause", "resume", "completion", "upgrade"} {
		if !strings.Contains(rootHelp, needle) {
			t.Fatalf("root help missing %q", needle)
		}
	}

	// Verify `completion bash --json` produces valid structured JSON.
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"completion", "bash", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("completion bash --json failed: code=%d stderr=%q", code, stderr.String())
	}
	var comp map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &comp); err != nil || comp["shell"] != "bash" || comp["script"] == "" {
		t.Fatalf("unexpected completion JSON: %q (err=%v)", stdout.String(), err)
	}
}

func TestHelpFormatFlagTopicAndPlatformContracts(t *testing.T) {
	// `clatch help --format json` must resolve root manifest rather than treating "json" as a command.
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"help", "--format", "json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("help --format json returned exit %d, stderr=%q", code, stderr.String())
	}
	var manifest map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &manifest); err != nil || manifest["commands"] == nil {
		t.Fatalf("invalid help --format json output: %q (err=%v)", stdout.String(), err)
	}

	// Leading valued flags must not pollute topicFor().
	if got := topicFor([]string{"--config", "/tmp/c.json", "status", "--help"}); got != "status" {
		t.Fatalf("topicFor with leading --config = %q, want status", got)
	}
	if got := topicFor([]string{"--format", "json", "guard", "verify"}); got != "guard verify" {
		t.Fatalf("topicFor with leading --format = %q, want guard verify", got)
	}

	// Conflicting --json and --format=text must emit JSON error deterministically in either order.
	for _, args := range [][]string{
		{"version", "--json", "--format=text"},
		{"version", "--format=text", "--json"},
		{"pause", "--for", "10m", "--until-resume", "--json"},
		{"pause", "--for", "-5m", "--json"},
		{"pause", "--for", "bogus", "--json"},
	} {
		stdout.Reset()
		stderr.Reset()
		code := execute(args, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("%v returned exit %d, want 2", args, code)
		}
		var env jsonErrorEnvelope
		if err := json.Unmarshal(stdout.Bytes(), &env); err != nil || env.Detail.Code != "INVALID_ARGUMENTS" {
			t.Fatalf("%v did not emit JSON error envelope: stdout=%q err=%v", args, stdout.String(), err)
		}
	}

	// detectConfigFileMode must recognize single-arm config via "policy" key.
	dir := t.TempDir()
	singlePath := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(singlePath, []byte(`{"policy":"/etc/clatch/approved-policy.json"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if mode := detectConfigFileMode(singlePath); mode != modeSingleArm {
		t.Fatalf("detectConfigFileMode(policy-only) = %v, want modeSingleArm", mode)
	}

	// Platform-specific unsupported subcommand contracts on macOS.
	if runtime.GOOS == "darwin" {
		for _, args := range [][]string{
			{"guard", "prepare", "--json"},
			{"guard", "ensure", "--json"},
			{"install", "recover", "--json"},
		} {
			stdout.Reset()
			stderr.Reset()
			code := execute(args, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("darwin %v returned exit %d, want 1 (UNSUPPORTED_PLATFORM)", args, code)
			}
			var env jsonErrorEnvelope
			if err := json.Unmarshal(stdout.Bytes(), &env); err != nil || env.Detail.Code != "UNSUPPORTED_PLATFORM" || !strings.Contains(env.Error, "requires Linux") {
				t.Fatalf("darwin %v unexpected envelope: stdout=%q err=%v", args, stdout.String(), err)
			}
		}

		// pf log must explicitly reject JSON mode with exit 2.
		stdout.Reset()
		stderr.Reset()
		if code := execute([]string{"pf", "log", "--json"}, &stdout, &stderr); code != 2 {
			t.Fatalf("pf log --json returned exit %d, want 2", code)
		}
	}

	// Non-config commands must reject unknown --config flag with exit 2 instead of silently ignoring it.
	for _, args := range [][]string{
		{"version", "--config", "/tmp/c.json"},
		{"schema", "--list", "--config", "/tmp/c.json"},
		{"completion", "bash", "--config", "/tmp/c.json"},
		{"init", "policy", "--config", "/tmp/c.json"},
		{"pf", "render", "--config", "/tmp/a.json", "/tmp/b.json"},
		{"pf", "launchd", "--config", "/tmp/a.json", "/tmp/b.json"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := execute(args, &stdout, &stderr); code != 2 {
			t.Fatalf("%v returned exit %d, want 2", args, code)
		}
	}

	// checkReport must include ok and error_detail consistently alongside legacy fields.
	rep, err := checkReport(inspectionOptions{formatOptions: formatOptions{json: true}, config: "/tmp/x.json"}, nil, "", errors.New("boom"))
	if err == nil {
		t.Fatal("expected error from checkReport")
	}
	m, ok := rep.value.(map[string]any)
	if !ok || m["ok"] != false || m["passed"] != false || m["error_detail"] == nil {
		t.Fatalf("unexpected checkReport payload: %#v", rep.value)
	}
}

// TestDispatchMatchesCommandCatalog parses dispatch.go via go/ast so every
// dispatched top-level command is guaranteed to exist in commandCatalog (and vice versa).
func TestDispatchMatchesCommandCatalog(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "dispatch.go", nil, 0)
	if err != nil {
		t.Fatalf("parse dispatch.go: %v", err)
	}
	dispatched := map[string]bool{
		"diagnostic": true, // handled before switch in Run()
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		ident, ok := sw.Tag.(*ast.Ident)
		if !ok || ident.Name != "cmd" {
			return true
		}
		for _, stmt := range sw.Body.List {
			cc, ok := stmt.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, expr := range cc.List {
				lit, ok := expr.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				if name, err := strconv.Unquote(lit.Value); err == nil {
					dispatched[name] = true
				}
			}
		}
		return false
	})

	catalogTop := make(map[string]bool)
	seen := make(map[string]bool)
	for _, spec := range commandCatalog {
		if seen[spec.Name] {
			t.Errorf("duplicate commandCatalog entry %q", spec.Name)
		}
		seen[spec.Name] = true
		if spec.Usage == "" || spec.Summary == "" || spec.Category == "" || len(spec.Platforms) == 0 {
			t.Errorf("commandCatalog entry %q has empty required metadata: %+v", spec.Name, spec)
		}
		wantLinuxOnly := len(spec.Platforms) == 1 && spec.Platforms[0] == "linux"
		if spec.LinuxOnly != wantLinuxOnly {
			t.Errorf("commandCatalog entry %q has LinuxOnly=%t but Platforms=%v", spec.Name, spec.LinuxOnly, spec.Platforms)
		}
		if !strings.Contains(spec.Name, " ") {
			catalogTop[spec.Name] = true
		}
	}

	for cmd := range dispatched {
		if !catalogTop[cmd] {
			t.Errorf("dispatch.go dispatches %q but it is missing from commandCatalog (help --json / completion)", cmd)
		}
	}
	for cmd := range catalogTop {
		if !dispatched[cmd] {
			t.Errorf("commandCatalog lists top-level command %q that is not dispatched in dispatch.go", cmd)
		}
	}
}

// TestJSONErrorEnvelopeAcrossCatalog verifies that unknown flags or commands
// under JSON mode always produce a single valid JSON error envelope on stdout.
func TestJSONErrorEnvelopeAcrossCatalog(t *testing.T) {
	for _, spec := range commandCatalog {
		if strings.Contains(spec.Name, " ") {
			continue
		}
		t.Run(spec.Name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{spec.Name, "--definitely-invalid-flag-xyz", "--json"}
			code := execute(args, &stdout, &stderr)
			if code == 0 {
				t.Fatalf("%v unexpectedly succeeded (stdout=%q)", args, stdout.String())
			}
			dec := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
			var env jsonErrorEnvelope
			if err := dec.Decode(&env); err != nil {
				t.Fatalf("%v did not emit valid JSON on stdout: %q (err=%v, stderr=%q)", args, stdout.String(), err, stderr.String())
			}
			var trailing any
			if err := dec.Decode(&trailing); err != io.EOF {
				t.Fatalf("%v emitted trailing data after JSON object on stdout: %q (err=%v)", args, stdout.String(), err)
			}
			if env.OK || env.Passed || env.Error == "" || env.Detail.Code == "" {
				t.Fatalf("%v emitted incomplete JSON error envelope: %+v", args, env)
			}
		})
	}
}
