package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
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
		{"unsupported_macos", unsupportedMacOSCommandError("watch"), "UNSUPPORTED_PLATFORM", false},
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

func TestHelpAndCompletionContractAlignment(t *testing.T) {
	// Ensure critical commands, subcommands, and flags remain synchronized in commandCatalog.
	requiredCmds := []string{
		"status", "health", "doctor", "explain", "stats", "guard", "config",
		"init", "schema", "completion", "install", "upgrade", "uninstall",
		"whitelist", "reload", "watch", "policy", "diagnostic", "pf", "nft", "bpf", "version",
	}
	for _, name := range requiredCmds {
		if _, ok := commandIndex[name]; !ok {
			t.Fatalf("commandCatalog missing command %q", name)
		}
	}

	// Verify macOS-capable commands are not marked LinuxOnly.
	for _, name := range []string{"status", "health", "stats", "guard", "guard verify", "install", "uninstall", "whitelist", "reload"} {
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
		"whitelist": {"--from-mihomo", "--resolve", "--dns", "--geoip", "--geoip-code"},
		"install":   {"--trial", "--config", "--profile"},
		"init":      {"--policy", "--from-mihomo", "--resolve", "--anchor", "--tun-cidr", "--expect-empty-aaaa"},
		"pf":        {"--tun", "--main", "--sync-mihomo", "--interface", "--limit"},
		"watch":     {"--interval", "--once", "--sync-mihomo", "--dns"},
	} {
		for _, f := range flags {
			if !hasFlag(cmd, f) {
				t.Fatalf("help catalog for %q missing flag %q", cmd, f)
			}
		}
	}

	// Verify root help lists pf and watch.
	rootHelp := renderRootHelp()
	for _, needle := range []string{"pf", "watch", "completion", "upgrade"} {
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
