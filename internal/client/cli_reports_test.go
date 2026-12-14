package client_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

func TestHealthProjection(t *testing.T) {
	for _, tt := range []struct {
		name, raw string
		want      client.Health
	}{
		{"macOS system DNS", `{"passed":true,"http":[{"role":"proxy","state":"passed"},{"role":"direct","state":"passed"}]}`, client.Health{Direct: "ok", Proxy: "ok"}},
		{"partial probe failure", `{"passed":false,"dns":[{"state":"passed"},{"state":"failed"}],"http":[{"role":"direct","state":"passed"},{"role":"proxy","state":"failed"}]}`, client.Health{DNS: "failed", Direct: "ok", Proxy: "failed"}},
		{"missing expected exit", `{"passed":false,"dns":[{"state":"passed"}],"http":[{"role":"direct","state":"passed"},{"role":"proxy","state":"skipped"}]}`, client.Health{DNS: "ok", Direct: "ok"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Round-trip through the CLI's report to catch schema drift.
			var report health.Report
			if err := json.Unmarshal([]byte(tt.raw), &report); err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := client.DecodeHealth(data); err != nil || got != tt.want {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
	for _, raw := range []string{
		`{"ok":false,"passed":false,"command":"health","error":"blocked"}`,
		`{"passed":true,"http":[{"role":"direct","state":"passed"},{"role":"direct","state":"passed"}]}`,
		`{"passed":true,"http":[{"role":"direct","state":"passed"},{"role":"proxy","state":"failed"}]}`,
		`{"passed":false,"http":[{"role":"direct","state":"passed"},{"role":"proxy","state":"passed"}],"conntrack_error":"failed"}`,
		`{"passed":true,"dns":[{"state":"unknown"}],"http":[{"role":"direct","state":"passed"},{"role":"proxy","state":"passed"}]}`,
	} {
		if _, err := client.DecodeHealth([]byte(raw)); !errors.Is(err, client.ErrReaderQuery) {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestExplainProjectionUsesLiveEvidence(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.9")
	config := policy.Verdict{Address: ip.String(), Decision: "allow_direct", MatchedPrefix: "192.0.2.0/24", AllowedDirect: true, FlagMask: policy.FlagDirect}
	live := policy.Verdict{Address: ip.String(), Decision: "deny_egress"}
	match := false
	report := engine.ExplainReport{Mode: "single-arm", Live: true, Verdict: config, LiveCheck: &live, LiveMatch: &match}
	decode := func(mode string) (client.Explanation, error) {
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		return client.DecodeExplain(raw, ip, mode)
	}
	got, err := decode("single-arm")
	if err != nil || !got.Live || !got.Mismatch || got.Decision != "deny_egress" || got.Address != ip.String() || got.Prefix != "" {
		t.Fatalf("expected live deny, got %+v, %v", got, err)
	}
	if _, err := decode("macos"); err == nil {
		t.Fatal("accepted another topology")
	}
	report.Mode = "macos"
	match = true
	if _, err := decode("macos"); err == nil {
		t.Fatal("inconsistent match accepted")
	}
	live = config
	if got, err := decode("macos"); err != nil || got.Mismatch || got.Prefix != config.MatchedPrefix {
		t.Fatalf("expected live allow, got %+v, %v", got, err)
	}
	report.Live = false
	if _, err := decode("macos"); err == nil {
		t.Fatal("accepted offline result")
	}
	report.Live = true
	live.MatchedPrefix = "198.51.100.0/24"
	report.Verdict = live
	if _, err := decode("macos"); err == nil {
		t.Fatal("accepted unrelated prefix")
	}
	report.LiveCheck = nil
	if _, err := decode("macos"); err == nil {
		t.Fatal("accepted missing verdict")
	}
}

func TestWhitelistNeverTrustsEmbeddedStatus(t *testing.T) {
	data := []byte(`{"action":"show","applied":false,"networks":["192.0.2.0/24"],"Verified":{"State":"healthy"}}`)
	got, err := client.DecodeWhitelist(data, "show")
	if err != nil || got.Verified != nil {
		t.Fatalf("unexpected verification: %+v, %v", got, err)
	}
}
