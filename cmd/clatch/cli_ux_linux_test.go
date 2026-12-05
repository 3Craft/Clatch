//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestWhitelistFlagOrderingAndValidation(t *testing.T) {
	// Flags after subcommand must work identically to flags before subcommand.
	req1, _, json1, err := parseWhitelistArgs([]string{"--config", "/tmp/c.json", "add", "198.51.100.1/32", "--apply", "--json"})
	if err != nil {
		t.Fatalf("flags before subcommand failed: %v", err)
	}
	req2, _, json2, err := parseWhitelistArgs([]string{"add", "198.51.100.1/32", "--config", "/tmp/c.json", "--dns", "192.0.2.1:5353", "--apply", "--json"})
	if err != nil {
		t.Fatalf("flags after subcommand failed: %v", err)
	}
	if req1.Config != req2.Config || req1.Action != "add" || req2.Action != "add" ||
		len(req2.Inputs) != 1 || req2.Inputs[0] != "198.51.100.1/32" || !req2.Apply || !json1 || !json2 || req2.DNS != "192.0.2.1:5353" {
		t.Fatalf("parsed mismatch: req1=%+v req2=%+v", req1, req2)
	}

	// Invalid flag returns exit code 2 (not 1).
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"whitelist", "show", "--bogus-flag"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for invalid whitelist flag, got %d (stderr=%q)", code, stderr.String())
	}
}

func TestExplainAndConfigCheckHumanAndJSON(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.json")
	approvedPath := filepath.Join(dir, "approved.json")
	cfgPath := filepath.Join(dir, "config.json")

	if err := os.WriteFile(sourcePath, []byte(`{"schema":1,"networks":["192.0.2.0/24","198.51.100.10/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := policy.Config{
		Interface:      "ens18",
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/test",
		ApprovedPolicy: approvedPath,
		LAN:            []string{"192.0.2.0/24"},
		Local:          []string{"192.0.2.10/32"},
		Proxy: &policy.Proxy{
			Kind:         "xray-core",
			Mode:         "tproxy",
			Service:      "xray.service",
			Binary:       "/usr/local/bin/xray",
			Config:       "/usr/local/etc/xray/config.json",
			PolicySource: sourcePath,
			DNSAddress:   "127.0.0.1",
			DNSPort:      53,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	src, err := policy.ReadSource(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := cfg.ApprovalFor(src)
	if err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, approvedPath, approved)
	writeJSONFile(t, cfgPath, cfg)

	// config check human output vs JSON output
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"config", "check", cfgPath}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "Configuration is valid") {
		t.Fatalf("config check text failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// explain direct IP (JSON) and blocked IP (text)
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"explain", "198.51.100.10", "--config", cfgPath, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("explain direct JSON failed: code=%d stderr=%q", code, stderr.String())
	}
	var rep explainReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil || rep.Verdict.Decision != "allow_direct" || !rep.Verdict.AllowedDirect {
		t.Fatalf("unexpected explain JSON: %s (err=%v)", stdout.String(), err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"explain", "1.1.1.1", "--config", cfgPath}, &stdout, &stderr); code != 0 ||
		!strings.Contains(stdout.String(), "deny_egress") || !strings.Contains(stdout.String(), "To allow") {
		t.Fatalf("explain blocked text failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// health human text output on missing DNS (non-JSON default is human text, not raw JSON!)
	cfgMultiLocal := cfg
	cfgMultiLocal.Local = []string{"192.0.2.10/32", "192.0.2.11/32"}
	cfgHealthPath := filepath.Join(dir, "health-cfg.json")
	writeJSONFile(t, cfgHealthPath, cfgMultiLocal)
	stdout.Reset()
	stderr.Reset()
	code := execute([]string{"health", "--config", cfgHealthPath}, &stdout, &stderr)
	if code != 1 || !strings.HasPrefix(stdout.String(), "Clatch health: FAILED") {
		t.Fatalf("health default text failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// nft render routes through stdout writer cleanly and supports --json.
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"nft", "render", cfgPath, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("nft render --json failed: code=%d stderr=%q", code, stderr.String())
	}
	var rendered struct {
		Rules string `json:"rules"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rendered); err != nil || !strings.Contains(rendered.Rules, "table inet") {
		t.Fatalf("unexpected nft render JSON: %q (err=%v)", stdout.String(), err)
	}

	// status --strict fails when gateway is unconfigured.
	stdout.Reset()
	stderr.Reset()
	if code := execute([]string{"status", "--strict"}, &stdout, &stderr); code != 1 {
		t.Fatalf("status --strict should exit 1 when unconfigured, got %d", code)
	}
}

func TestDoctorHelpersAndJSONOutput(t *testing.T) {
	maj, min, ok := parseKernelVersion("6.12.15-amd64")
	if !ok || maj != 6 || min != 12 {
		t.Fatalf("parseKernelVersion(6.12.15-amd64) = %d.%d (%t)", maj, min, ok)
	}
	maj, min, ok = parseKernelVersion("5.15.0-generic")
	if !ok || maj != 5 || min != 15 {
		t.Fatalf("parseKernelVersion(5.15.0-generic) = %d.%d (%t)", maj, min, ok)
	}

	var stdout, stderr bytes.Buffer
	_ = execute([]string{"doctor", "--json"}, &stdout, &stderr)
	var rep doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil || len(rep.Checks) == 0 {
		t.Fatalf("doctor --json invalid: %q (err=%v)", stdout.String(), err)
	}
}
