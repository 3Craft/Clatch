package linuxcli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/policy"
)

// Drive the complete desktop-to-helper projection without running a real
// system command, requesting authorization, or installing network rules.
type step struct {
	cmd      string
	response any
}

func scripted(t *testing.T, steps ...step) command {
	t.Helper()
	run := command(func(args ...string) ([]byte, error) {
		if len(steps) == 0 {
			t.Fatalf("unexpected command: %q", args)
		}
		next := steps[0]
		steps = steps[1:]
		if !slices.Equal(args, strings.Fields(next.cmd)) {
			t.Fatalf("expected %q, got %q", next.cmd, args)
		}
		if err, ok := next.response.(error); ok {
			return nil, err
		}
		return json.Marshal(next.response)
	})
	t.Cleanup(func() {
		if len(steps) > 0 {
			t.Errorf("missing command %q", steps[0].cmd)
		}
	})
	return run
}

func helper(t *testing.T, steps ...step) *Host {
	run := scripted(t, steps...)
	return &Host{authorize: func(_ context.Context, args ...string) (receipt, error) {
		return run.request(args)
	}}
}

func healthy() engine.StatusReport {
	return engine.StatusReport{Mode: "single-arm", State: "healthy", Healthy: true, Details: map[string]any{
		"interface": "eth0", "guard_verified": true, "backend": "mihomo", "direct_networks": 3,
	}}
}

func TestPassiveStatusAndInvalidInputNeverAuthorize(t *testing.T) {
	h := &Host{config: filepath.Join(t.TempDir(), "config.json"), authorize: func(context.Context, ...string) (receipt, error) {
		t.Fatal("unexpected privileged request")
		return receipt{}, nil
	}}
	ctx := t.Context()
	if s, err := h.Status(ctx); err != nil || s.State != "unconfigured" {
		t.Fatalf("missing config: %+v, %v", s, err)
	}
	if err := os.WriteFile(h.config, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Status(ctx); !errors.Is(err, client.ErrVerifyPermission) {
		t.Fatal(err)
	}
	if _, err := h.Pause(ctx, 23*time.Second); !errors.Is(err, client.ErrMinutes) {
		t.Fatal(err)
	}
	if _, err := h.Add(ctx, "192.0.2.1/24"); !errors.Is(err, client.ErrInput) {
		t.Fatal(err)
	}
	if _, err := h.Remove(ctx, "--all"); !errors.Is(err, client.ErrInput) {
		t.Fatal(err)
	}
	if _, err := h.Explain(ctx, netip.Addr{}); !errors.Is(err, client.ErrInput) {
		t.Fatal(err)
	}
	if _, err := h.UpdateGeoIP(ctx, client.GeoIPSelection{Preset: "custom", StateSHA256: strings.Repeat("a", 64)}, nil); !errors.Is(err, client.ErrGeoIPChanged) {
		t.Fatal(err)
	}
}

func TestHelperRejectsUnexpectedArguments(t *testing.T) {
	run := command(func(...string) ([]byte, error) { t.Fatal("unexpected invocation"); return nil, nil })
	for _, args := range [][]string{
		nil, {"uninstall"}, {"status", "--config", "/tmp/other"}, {"pause", "--persist"}, {"pause", "0"},
		{"pause", "5", "--stop-capture"}, {"show", "--all"}, {"add", "192.0.2.1/16"}, {"remove", "--apply"},
		{"geoip", "v2fly", "x"}, {"geoip", "https://example.com", strings.Repeat("a", 64)}, {"explain", "--live"},
		{"explain", "192.0.2.1", "tcp", "443", "0", "--live"},
		{"explain", "192.0.2.1", "udp", "53", "-1", "eth0"},
		{"explain", "192.0.2.1", "tcp", "443", "0", "eth0", "--config"},
		{"explain", "192.0.2.1", "tcp", "0", "0", "eth0"},
	} {
		if _, err := run.request(args); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestStatusEvidenceAndTrial(t *testing.T) {
	s := healthy()
	stats := engine.StatsReport{Mode: "single-arm", DenyTotal: 508}
	h := helper(t, step{"status", s}, step{"stats", stats})
	got, err := h.AuthorizedStatus(t.Context())
	if err != nil || got.State != "healthy" || got.Interface != "eth0" || got.Backend != "mihomo" || got.Verify.ExpectedNetworks != 3 || *got.Denied != 508 {
		t.Fatalf("got %+v, %v", got, err)
	}
	s.Details["deployment"] = map[string]any{"kind": "install", "backup": backupPath, "state": "applied", "rollback_deadline": "2026-01-01T00:00:00Z"}
	h = helper(t, step{"status", s}, step{"stats", os.ErrPermission})
	if got, err = h.AuthorizedStatus(t.Context()); err != nil || got.State != "pending" || got.CanResume || got.ExpiresAt == "" || got.Denied != nil {
		t.Fatalf("trial: %+v, %v", got, err)
	}
	s.Details["guard_verified"] = false
	if _, err = helper(t, step{"status", s}).AuthorizedStatus(t.Context()); err == nil {
		t.Fatal("accepted missing guard verification")
	}
	s = healthy()
	s.Mode = "routed"
	if _, err = helper(t, step{"status", s}).AuthorizedStatus(t.Context()); err == nil {
		t.Fatal("accepted another topology")
	}
}

func TestPauseAndResumeEvidence(t *testing.T) {
	const end = "2026-01-01T00:00:00Z"
	lease := engine.PauseReport{Mode: "single-arm", Paused: true, ExpiresAt: end, Warnings: []string{"check timer"}}
	expired := engine.StatusReport{Mode: "single-arm", State: "degraded", Details: map[string]any{"pause": map[string]string{"expires_at": end}}}
	h := helper(t, step{"pause --for 15m", lease}, step{"status", expired}, step{"stats", os.ErrNotExist},
		step{"resume", engine.ResumeReport{Mode: "single-arm", Resumed: true}}, step{"status", healthy()}, step{"stats", engine.StatsReport{Mode: "single-arm"}})
	ctx := t.Context()
	if s, err := h.Pause(ctx, 15*time.Minute); err != nil || !s.CanResume || s.ExpiresAt != end || len(s.Warnings) != 1 {
		t.Fatalf("pause: %+v, %v", s, err)
	}
	if s, err := h.AuthorizedStatus(ctx); err != nil || !s.CanResume || s.State != "degraded" || s.Denied != nil {
		t.Fatalf("expired: %+v, %v", s, err)
	}
	if s, err := h.Resume(ctx); err != nil || s.CanResume || s.State != "healthy" || s.Denied == nil || *s.Denied != 0 {
		t.Fatalf("resume: %+v, %v", s, err)
	}
}

func grouped(hash string) policy.DirectWhitelistResult {
	return policy.DirectWhitelistResult{Action: "show", Networks: []string{"192.0.2.1/32", "198.51.100.0/24"}, Sources: &policy.WhitelistSources{
		CustomNetworks: []string{"192.0.2.1/32"}, GeoIPCodes: []string{"CN"}, GeoIPPreset: "v2fly", GeoIPStateSHA256: hash,
	}}
}

func TestWhitelistRecheck(t *testing.T) {
	show := grouped(strings.Repeat("a", 64))
	add := policy.DirectWhitelistResult{Action: "add", Applied: true, Networks: show.Networks}
	h := helper(t, step{"whitelist add 192.0.2.1/32 --apply", add}, step{"whitelist show", show},
		step{"status", healthy()}, step{"stats", os.ErrNotExist}, step{"whitelist show", show})
	list, err := h.Add(t.Context(), "192.0.2.1")
	if err != nil || !list.Applied || list.Verified == nil || list.Verified.State != "healthy" || !slices.Equal(list.Networks, show.Sources.CustomNetworks) {
		t.Fatalf("whitelist: %+v, %v", list, err)
	}
	if _, err = h.Remove(t.Context(), "198.51.100.0/24"); !errors.Is(err, client.ErrNotFound) {
		t.Fatalf("managed entry editable: %v", err)
	}
	h = helper(t, step{"whitelist add 192.0.2.1/32 --apply", add}, step{"whitelist show", os.ErrPermission})
	if _, err = h.Add(t.Context(), "192.0.2.1"); !errors.Is(err, client.ErrAppliedUnverified) {
		t.Fatalf("missing receipt: %v", err)
	}
}

func TestGeoIPUpdate(t *testing.T) {
	hash := strings.Repeat("b", 64)
	show := grouped(hash)
	selection := client.GeoIPSelection{Preset: "v2fly", StateSHA256: hash}
	cmd := "whitelist refresh --source v2fly --geoip-code CN --expect-geoip-state " + hash + " --apply"
	update := policy.GeoIPRefreshResult{Action: "refresh", Codes: []string{"CN"}, SHA256Verified: true, GeoIPSHA256: strings.Repeat("a", 64),
		Guardrails: policy.GeoIPGuardrailReport{Passed: true}, Applied: true, Reload: &policy.ReloadResult{NFTApplied: true}, GeoIPAdded: 4, GeoIPRemoved: 1}
	h := helper(t, step{"whitelist show", show}, step{cmd, update}, step{"whitelist show", show}, step{"status", healthy()}, step{"stats", os.ErrNotExist})
	started := 0
	result, err := h.UpdateGeoIP(t.Context(), selection, func() { started++ })
	if err != nil || started != 1 || result.List == nil || result.Verified == nil || result.Added != 4 || result.Removed != 1 || !result.Applied {
		t.Fatalf("update: %+v, %v", result, err)
	}
	h = helper(t, step{"whitelist show", grouped(strings.Repeat("c", 64))})
	if _, err = h.UpdateGeoIP(t.Context(), selection, func() {}); !errors.Is(err, client.ErrGeoIPChanged) {
		t.Fatalf("stale snapshot: %v", err)
	}
	update.Reload.NFTApplied = false
	h = helper(t, step{"whitelist show", show}, step{cmd, update})
	if _, err = h.UpdateGeoIP(t.Context(), selection, func() {}); !errors.Is(err, client.ErrReaderQuery) {
		t.Fatalf("unconfirmed reload: %v", err)
	}
}

func TestDiagnostics(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.11")
	v := policy.Verdict{Address: ip.String(), Decision: "deny_egress"}
	yes := true
	report := engine.ExplainReport{Mode: "single-arm", Live: true, LiveCheck: &v, Verdict: v, LiveMatch: &yes}
	h := helper(t, step{"explain 192.0.2.11 --live", report}, step{"health", json.RawMessage(`{"dns":[{"state":"passed"}],"http":[{"role":"direct","state":"passed"},{"role":"proxy","state":"failed"}],"passed":false}`)})
	if e, err := h.Explain(t.Context(), ip); err != nil || !e.Live || e.Decision != "deny_egress" {
		t.Fatalf("explain: %+v, %v", e, err)
	}
	if result, err := h.Check(t.Context()); err != nil || result.DNS != "ok" || result.Direct != "ok" || result.Proxy != "failed" {
		t.Fatalf("health: %+v, %v", result, err)
	}
}

func TestFlowHelperProjection(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.11")
	v := policy.Verdict{Address: ip.String(), Decision: "deny_egress"}
	yes := true
	f := policy.Flow{Protocol: "udp", Port: 53, SourcePort: 51234, Interface: "eth0"}
	report := engine.ExplainReport{Mode: "single-arm", Live: true, LiveCheck: &v, Verdict: v, LiveMatch: &yes, Flow: f}
	const cmd = "explain 192.0.2.11 --live --proto udp --port 53 --source-port 51234 --interface eth0"
	h := helper(t, step{cmd, report})
	if got, err := h.ExplainFlow(t.Context(), ip, f); err != nil || got.Flow != f || !got.Live || got.Decision != "deny_egress" {
		t.Fatal(got, err)
	}
	report.Flow = policy.Flow{}
	h = helper(t, step{cmd, report})
	if _, err := h.ExplainFlow(t.Context(), ip, f); !errors.Is(err, client.ErrReaderQuery) {
		t.Fatal("accepted a partial address-only response", err)
	}
}

func TestPreferences(t *testing.T) {
	t.Setenv("LC_ALL", "zh_CN.UTF-8")
	h := &Host{prefs: filepath.Join(t.TempDir(), "clatch", "desktop.json")}
	if p := h.Preferences(); !p.Chinese || p.Minutes != 15 || p.Language != "system" {
		t.Fatal(p)
	}
	if err := h.SetMinutes(45); err != nil {
		t.Fatal(err)
	}
	if err := h.SetLanguage("en"); err != nil {
		t.Fatal(err)
	}
	if h.SetLanguage("unknown") == nil || h.SetMinutes(0) == nil {
		t.Fatal("invalid preferences saved")
	}
	if p := h.Preferences(); p.Minutes != 45 || p.Language != "en" {
		t.Fatal(p)
	}
}
