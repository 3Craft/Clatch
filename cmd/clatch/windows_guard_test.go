package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"clatch-gateway/internal/winguard"
)

func TestWindowsPlanCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "windows host.json")
	if err := os.WriteFile(path, []byte(`{"direct_cidrs":["192.0.2.42/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := execute([]string{"windows", "plan", "--json", "--config", path}, &stdout, &stderr)
	var plan winguard.Report
	if code != 0 || json.Unmarshal(stdout.Bytes(), &plan) != nil || plan.Action != "plan" || plan.Active || plan.IPv4Blocks != 3 || !slices.Equal(plan.DirectCIDRs, []string{"127.0.0.0/8", "192.0.2.42/32"}) {
		t.Fatalf("exit %d, stdout %s, stderr %s", code, stdout.String(), stderr.String())
	}
	for _, contents := range []string{`{}`, `{"direct_cidrs":null}`, `{"direct_cidrs":[],"unknown":1}`, `{"direct_cidrs":[]} {}`, `{"direct_cidrs":["0.0.0.0/0"]}`} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		stdout.Reset()
		if code := execute([]string{"windows", "plan", "--config", path, "--json"}, &stdout, &stderr); code != 1 || !json.Valid(stdout.Bytes()) {
			t.Errorf("invalid config %s: exit %d, stdout %s", contents, code, stdout.String())
		}
	}
}

func TestWindowsGuardRequiresExplicitMutation(t *testing.T) {
	for _, args := range [][]string{
		{"apply", "--config", "unused"}, {"apply", "--yes"}, {"remove"}, {"remove", "--yes=false"},
		{"remove", "--config", "unused", "--yes"}, {"verify"}, {"plan", "--config", "unused", "--yes"},
	} {
		var stdout, stderr bytes.Buffer
		code := execute(append(append([]string{"windows"}, args...), "--json"), &stdout, &stderr)
		var env jsonErrorEnvelope
		if code != 2 || json.Unmarshal(stdout.Bytes(), &env) != nil || env.Detail.Code != "INVALID_ARGUMENTS" {
			t.Errorf("%v: exit %d, stdout %s", args, code, stdout.String())
		}
	}
	if runtime.GOOS != "windows" {
		var stdout, stderr bytes.Buffer
		code := execute([]string{"windows", "verify", "--config", "unused", "--json"}, &stdout, &stderr)
		var env jsonErrorEnvelope
		if code != 1 || json.Unmarshal(stdout.Bytes(), &env) != nil || env.Detail.Code != "UNSUPPORTED_PLATFORM" {
			t.Errorf("exit %d, stdout %s", code, stdout.String())
		}
	}
}
