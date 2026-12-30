package linuxcli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/policy"
)

func TestDesktopUpdateInstallRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clatch-install.json")
	for _, tc := range []struct {
		json           string
		pending, valid bool
	}{
		{`{"backup":"/root/clatch-install","state":"confirmed"}`, false, true},
		{`{"backup":"/root/clatch-install","state":"armed"}`, true, true},
		{`{"backup":"/root/clatch-install","state":"applied"}`, true, true},
		{`{"state":"unknown"}`, false, false},
		{`{"state":"confirmed"}`, false, false},
		{`{"backup":"../backup","state":"confirmed"}`, false, false},
		{`{"state":"confirmed","extra":1}`, false, false},
		{`{"state":`, false, false},
	} {
		if err := os.WriteFile(path, []byte(tc.json), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := readInstallRecord(path)
		if (err == nil) != tc.valid || r.pending() != tc.pending || tc.valid && r.Backup != backupPath {
			t.Fatalf("record %q: %#v %v", tc.json, r, err)
		}
	}
}

func trialReport(backup, state string, end time.Time) engine.StatusReport {
	s := healthy()
	s.Details["deployment"] = map[string]any{
		"kind": "install", "backup": backup, "state": state, "rollback_deadline": end,
	}
	return s
}

func TestInstallPreviewAndTrial(t *testing.T) {
	p := deploy.InstallProfile{
		Interface: "eth0", Gateway: "192.0.2.1", Address: "192.0.2.2/24", LAN: []string{"192.0.2.0/24"},
		Proxy: &policy.Proxy{Service: "proxy.service"},
	}
	plan := step{"install plan " + profilePath, map[string]any{
		"interface": "eth0", "backend": "proxy.service", "network_stack": "systemd-networkd",
		"backend_active": false,
		"network_sha256": strings.Repeat("a", 64), "files": []string{cliPath, policy.DefaultConfigPath, recordPath},
	}}
	apply := step{"install apply " + profilePath + " " + backupPath, map[string]string{
		"state": "applied", "backup": backupPath, "rollback_timer": "clatch-install-rollback-123.timer",
	}}
	after := trialReport(backupPath, "applied", time.Now().Add(10*time.Minute))
	run := scripted(t, plan, plan, apply, step{"status", after}, step{"stats", os.ErrNotExist})
	check := func(string) error { return nil }
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	h := &Host{authorize: func(_ context.Context, args ...string) (receipt, error) {
		switch {
		case slices.Equal(args, []string{"plan"}):
			r, err := run.initialize(p, "", check)
			r.MissingExits = true
			return r, err
		case len(args) == 2 && args[0] == "start-trial":
			return run.initialize(p, args[1], check)
		default:
			t.Fatalf("unexpected action %q", args)
			return receipt{}, nil
		}
	}}
	if _, err := h.Setup(t.Context(), client.StartTrial, client.InstallInput{}); !errors.Is(err, client.ErrInput) {
		t.Fatal("accepted an unreviewed deploy")
	}
	preview, err := h.Setup(t.Context(), client.PlanInstall, client.InstallInput{})
	if err != nil || preview.Status != nil || !strings.Contains(preview.Summary, p.Address) ||
		!strings.Contains(preview.Summary, p.LAN[0]) || !strings.Contains(preview.Summary, p.Proxy.Service) ||
		!strings.Contains(preview.Summary, "代理服务已停止") || !strings.Contains(preview.Summary, "未设置预期出口") {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	// The profile may change while the confirmation dialog is open.
	changed := p
	changed.Address = "192.0.2.8/24"
	if _, err := scripted(t, plan).initialize(changed, h.preview, check); err == nil {
		t.Fatal("accepted a stale plan")
	}
	if _, err := scripted(t, plan).initialize(p, h.preview, func(string) error { return os.ErrPermission }); err == nil {
		t.Fatal("accepted an untrusted destination")
	}
	result, err := h.Setup(t.Context(), client.StartTrial, client.InstallInput{})
	if err != nil || result.Status == nil || result.Status.State != "pending" || result.Status.ExpiresAt == "" {
		t.Fatalf("trial: %+v, %v", result, err)
	}
	if _, err := h.Setup(t.Context(), client.StartTrial, client.InstallInput{}); !errors.Is(err, client.ErrInput) {
		t.Fatal("accepted a replay of the same plan")
	}
}

func TestOnlyActiveManagedTrialCanBeConfirmedOrRecovered(t *testing.T) {
	end := time.Now().Add(5 * time.Minute)
	before := trialReport(backupPath, "applied", end)
	after := trialReport(backupPath, "confirmed", end)
	stats := step{"stats", os.ErrNotExist}
	keep := step{"install confirm " + backupPath, map[string]string{"backup": backupPath, "state": "confirmed"}}
	undo := step{"install recover " + backupPath, map[string]any{"backup": backupPath, "state": "rolled_back", "protection_retained": true}}
	run := scripted(t, step{"status", before}, stats, keep, step{"status", after}, stats, step{"status", before}, stats, undo)
	h := &Host{authorize: func(_ context.Context, args ...string) (receipt, error) {
		if len(args) != 2 || (args[0] != "keep-trial" && args[0] != "rollback-trial") {
			t.Fatalf("unexpected action %q", args)
		}
		return run.finishTrial(args[0] == "keep-trial", args[1])
	}}
	if r, err := h.Setup(t.Context(), client.KeepTrial, client.InstallInput{Deadline: end.Format(time.RFC3339)}); err != nil || r.Status == nil || r.Status.State != "healthy" {
		t.Fatalf("confirm: %+v, %v", r, err)
	}
	if r, err := h.Setup(t.Context(), client.RollbackTrial, client.InstallInput{Deadline: end.Format(time.RFC3339)}); err != nil || r.Status == nil || r.Status.State != "unconfigured" || len(r.Status.Warnings) == 0 {
		t.Fatalf("rollback: %+v, %v", r, err)
	}
	if _, err := scripted(t, step{"status", before}, stats).finishTrial(true, end.Add(time.Second).Format(time.RFC3339)); err == nil {
		t.Fatal("confirmed different trial")
	}
	for _, s := range []engine.StatusReport{
		healthy(), after, trialReport("/root/different", "applied", end), trialReport(backupPath, "armed", end),
	} {
		for _, confirm := range []bool{true, false} {
			if _, err := scripted(t, step{"status", s}, stats).finishTrial(confirm, end.Format(time.RFC3339)); err == nil {
				t.Errorf("unexpected trial management for %+v", s)
			}
		}
	}
	stale := trialReport(backupPath, "applied", time.Now().Add(-time.Minute))
	if _, err := scripted(t, step{"status", stale}, stats).finishTrial(true, end.Format(time.RFC3339)); err == nil {
		t.Fatal("confirmed after deadline")
	}
	race := step{"install recover " + backupPath, map[string]string{"state": "confirmed"}}
	if _, err := scripted(t, step{"status", before}, stats, race).finishTrial(false, end.Format(time.RFC3339)); err == nil {
		t.Fatal("reported a rollback after concurrent confirmation")
	}
}
