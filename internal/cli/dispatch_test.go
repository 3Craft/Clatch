package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"clatch-gateway/internal/bootstrap"
)

// Exercise the same native drivers as the installed CLI without exiting the test process.
func execute(args []string, stdout, stderr io.Writer) int {
	return Command{Engine: bootstrap.NewEngine()}.Run(args, stdout, stderr)
}

func TestBuildMetadata(t *testing.T) {
	build := BuildInfo{Version: "v0.5.0", Commit: "ffa3b7e", BuildTime: "2026-12-12T05:00:00Z"}
	cmd := Command{Build: build}
	var stdout, stderr bytes.Buffer
	if code := cmd.Run([]string{"version", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("version: exit %d, stderr=%q", code, stderr.String())
	}
	var info versionInfo
	if err := json.Unmarshal(stdout.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.Version != build.Version || info.Commit != build.Commit || info.BuildTime != build.BuildTime {
		t.Fatalf("version lost build metadata: %+v", info)
	}
	stdout.Reset()
	if code := cmd.Run([]string{"help", "--json"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("help: exit %d, stderr=%q", code, stderr.String())
	}
	var help helpManifest
	if err := json.Unmarshal(stdout.Bytes(), &help); err != nil {
		t.Fatal(err)
	}
	if help.Version != build.Version || help.CLISchemaVersion != 1 || info.CLISchemaVersion != help.CLISchemaVersion {
		t.Errorf("version and help disagree with CLI v1 metadata: version=%+v help=%q schema=%d", info, help.Version, help.CLISchemaVersion)
	}
}

// Keep representative v0.5.0 JSON responses and exit codes stable across clients.
// The Windows CLI and desktop use the same offline policy and plan fixtures.
func TestCLIContracts(t *testing.T) {
	base := filepath.Join("..", "..", "testdata", "contracts")
	for _, tc := range []struct {
		fixture string
		args    []string
		code    int
	}{
		{"cli/help-status.json", []string{"help", "status", "--json"}, 0},
		{"cli/schema-list.json", []string{"schema", "--list", "--json"}, 0},
		{"cli/pause-invalid.json", []string{"pause", "--for", "bogus", "--json"}, 2},
		{"windows/plan.json", []string{"windows", "plan", "--config", filepath.Join(base, "windows", "guard.json"), "--json"}, 0},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			fixture, err := os.ReadFile(filepath.Join(base, tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := execute(tc.args, &stdout, &stderr); code != tc.code || stderr.Len() != 0 {
				t.Fatalf("%v: exit %d, stderr=%q, stdout=%q", tc.args, code, stderr.String(), stdout.String())
			}
			var got, want any
			if err := json.Unmarshal(fixture, &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%v: got %s, want %s", tc.args, stdout.String(), fixture)
			}
		})
	}
}
