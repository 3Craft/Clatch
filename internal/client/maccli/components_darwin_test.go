package maccli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/client"
)

func TestPinnedInstaller(t *testing.T) {
	app := filepath.Join(t.TempDir(), "Clatch 'local test'.app")
	exe := filepath.Join(app, "Contents/MacOS/Clatch")
	path := filepath.Join(app, "Contents/Resources/install-reader.sh")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	const script = "fixture"
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	reader, cli := strings.Repeat("1", 64), strings.Repeat("2", 64)
	pins := fmt.Sprintf("%x,%s,%s", sha256.Sum256([]byte(script)), reader, cli)
	h := Host{}
	for _, tc := range []struct{ path, hashes string }{
		{exe, ""}, {exe, "wrong," + reader + "," + cli}, {"/tmp/Clatch", pins},
	} {
		if err := h.installComponents(t.Context(), tc.path, tc.hashes, client.Components{}); !errors.Is(err, client.ErrComponentBundle) {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		reply         string
		failure, want error
	}{
		{"clatch.cancelled\n", nil, client.ErrCancelled},
		{"", errors.New("Unsafe path: /usr/local"), client.ErrComponentConflict},
		{"", errors.New("bootstrap failed"), client.ErrComponentInstall},
		{"installed", nil, nil},
	} {
		calls := 0
		h.run = func(_ context.Context, input, program string, args ...string) ([]byte, error) {
			calls++
			want := []string{"-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "/bin/bash", "-s", "--", "--components", app, reader, cli, "absent", "absent"}
			if input != script || program != "/usr/bin/env" || !slices.Equal(args, want) {
				t.Fatal(input, program, args)
			}
			return []byte(tc.reply), tc.failure
		}
		if err := h.installComponents(t.Context(), exe, pins, client.Components{}); !errors.Is(err, tc.want) || calls != 1 {
			t.Fatal(err, calls)
		}
	}
}

func TestComponentVersions(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, tc := range []struct {
		cli, reader, target     string
		cliUpdate, readerUpdate bool
	}{
		{"v0.9.9", "legacy", "v0.10.0", true, true},
		{"v0.10.0", "legacy", "v0.10.0", false, true},
		{"0.10.0", "v0.11.0", "v0.10.1", true, false},
		{"v0.12.0", "v0.10.0", "v0.11.0", false, true},
		{"v0.11.0+build.1", "v0.11.0", "v0.11.0+build.2", false, false},
		{"v1.0.0-rc.9", "v1.0.0", "v1.0.0-rc.10", true, false},
		{"dev", "legacy", "dev", false, false},
		{"dev", "unversioned", "v0.11.0", false, false},
	} {
		report := parseComponents(hash+" "+tc.cli+"\n"+hash+" "+tc.reader+"\n", tc.target)
		if report.Failed || report.CLI.Update != tc.cliUpdate || report.Reader.Update != tc.readerUpdate ||
			report.HasUpdate() != (tc.cliUpdate || tc.readerUpdate) {
			t.Errorf("%+v: %+v", tc, report)
		}
		if (componentExpectation(report.CLI) == hash) != tc.cliUpdate || (componentExpectation(report.Reader) == hash) != tc.readerUpdate {
			t.Error("wrong authorized targets", report)
		}
	}
	for _, raw := range []string{"", "absent\nabc legacy", "absent\nabsent\nabsent", "absent\n" + hash + " bad input"} {
		if !parseComponents(raw, "v1.0.0").Failed {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestComponentCheckNeverAuthorizesOrReplaysStalePlan(t *testing.T) {
	calls := 0
	h := Host{run: func(_ context.Context, input, program string, args ...string) ([]byte, error) {
		calls++
		if input != componentProbe || program != "/usr/bin/env" || !slices.Equal(args, []string{"-i", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "/bin/sh", "-s"}) ||
			strings.Contains(input, "osascript") || strings.Contains(input, "sudo") {
			t.Fatal(program, args)
		}
		return []byte("absent\nabsent\n"), nil
	}}
	plan := h.CheckComponents(t.Context())
	if plan.Failed || plan.HasUpdate() || plan.CLI.Version != "" || plan.Reader.Version != "" {
		t.Fatal(plan)
	}
	plan.CLI.Version = "v0.10.0"
	if err := h.InstallComponents(t.Context(), plan); !errors.Is(err, client.ErrComponentChanged) || calls != 2 {
		t.Fatal(err, calls)
	}
}
