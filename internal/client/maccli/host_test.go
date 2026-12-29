package maccli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/policy"
)

// Read the fixture through the CLI's actual result types first. A removed or
// renamed field at either end must break the contract tests.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "contracts", "macos", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	switch name {
	case "status", "expired":
		status := roundTrip[engine.StatusReport](t, raw)
		if name == "status" {
			details, err := json.Marshal(status.Details["verify"])
			if err != nil {
				t.Fatal(err)
			}
			status.Details["verify"] = roundTrip[macos.VerifyReport](t, details)
		}
		return encode(t, status)
	case "pause":
		return encode(t, roundTrip[engine.PauseReport](t, raw))
	case "whitelist":
		return encode(t, roundTrip[policy.DirectWhitelistResult](t, raw))
	default:
		t.Fatalf("unknown fixture %q", name)
		return nil
	}
}

func roundTrip[T any](t *testing.T, data []byte) T {
	t.Helper()
	var out T
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func encode[T any](t *testing.T, v T) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func stub(t *testing.T, data []byte, want string) *Host {
	t.Helper()
	return &Host{run: func(ctx context.Context, script, path string, args ...string) ([]byte, error) {
		t.Helper()
		if path != "/usr/bin/osascript" || !slices.Equal(args, []string{"-"}) {
			t.Fatalf("unexpected launcher: %s %q", path, args)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing authorization deadline")
		}
		if !strings.Contains(script, "with administrator privileges") || !strings.Contains(script, strconv.Quote(preflight+want)) {
			t.Fatalf("unexpected script: %s", script)
		}
		return data, nil
	}}
}

func readerStub(t *testing.T, data []byte, want string) *Host {
	t.Helper()
	return &Host{query: func(_ context.Context, action string) (reply, error) {
		if action != want {
			t.Fatalf("unexpected read %q", action)
		}
		if action == "status" {
			return statusReply(data)
		}
		return listReply(data)
	}}
}

func TestReadsNeverAuthorize(t *testing.T) {
	h := &Host{query: func(_ context.Context, _ string) (reply, error) {
		return reply{}, client.ErrReaderUnavailable
	}, run: func(context.Context, string, string, ...string) ([]byte, error) {
		t.Fatal("read requested authorization")
		return nil, nil
	}}
	if _, err := h.Status(t.Context()); !errors.Is(err, client.ErrReaderUnavailable) {
		t.Fatal(err)
	}
	if _, err := h.List(t.Context()); !errors.Is(err, client.ErrReaderUnavailable) {
		t.Fatal(err)
	}
	for _, action := range []string{"status", "show", "health", "explain 192.0.2.1"} {
		if _, err := h.authorized(t.Context(), request{action: action}); err == nil {
			t.Fatal("accepted privileged read")
		}
	}
}

func TestDetachedAnchorRequiresPositiveEvidence(t *testing.T) {
	const detached = `{"state":"degraded","mode":"macos","summary":"","issues":["pfctl: Table does not exist."],
		"details":{"pf_token_set":true,"verify":{"pf_enabled":true,"main_anchor_checked":true,"main_anchor_attached":false,
		"anchor_rule_count":0,"expected_networks":2,"detected_tun_devices":["utun1024"]}}}`
	for _, tc := range []struct {
		name, replace, with, state string
		repair                     bool
	}{
		{"installed", "", "", "degraded", true},
		{"fresh policy with system PF on", `"pf_token_set":true`, `"pf_token_set":false`, "inactive", false},
		{"unknown installation", `"pf_token_set":true,`, "", "degraded", false},
		{"inspection failed or older CLI", `"main_anchor_checked":true,`, "", "degraded", false},
		{"missing attachment field", `"main_anchor_attached":false,`, "", "degraded", false},
		{"attached", `"main_anchor_attached":false`, `"main_anchor_attached":true`, "degraded", false},
		{"disabled", `"pf_enabled":true`, `"pf_enabled":false`, "degraded", false},
		{"lease", `"details":{`, `"details":{"pause":{},`, "degraded", false},
		{"trial", `"details":{`, `"details":{"pending":{"rollback_at":"2099-01-01T00:00:00Z"},`, "pending", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(detached, tc.replace, tc.with, 1)
			reply, err := statusReply([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			st := client.State{Mac: true, Installer: true, Status: *reply.Status}
			if st.Status.State != tc.state || st.DetachedGuard() != tc.repair || st.Can(client.PlanInstall) != (tc.state == "inactive") ||
				len(st.Status.Issues) != 1 || strings.Contains(string(encode(t, reply)), "pf_token_set") {
				t.Fatalf("unexpected projection: %+v", st.Status)
			}
		})
	}
}

func TestAllowedTunnelProjection(t *testing.T) {
	const raw = `{"state":"degraded","mode":"macos","summary":"","details":{"verify":{
		"pf_enabled":true,"main_anchor_checked":true,"main_anchor_attached":true,"expected_networks":2,
		"detected_tun_devices":["utun9"],"anchor_tun_devices":["utun2","utun1024"]}}}`
	for _, tc := range []struct {
		from, to string
		want     []string
	}{
		{"", "", []string{"utun2", "utun1024"}},
		{`["utun2","utun1024"]`, "[]", []string{}},
		{`"main_anchor_attached":true`, `"main_anchor_attached":false`, nil},
		{`"main_anchor_checked":true`, `"main_anchor_checked":false`, nil},
		{`"pf_enabled":true`, `"pf_enabled":false`, nil},
	} {
		reply, err := statusReply([]byte(strings.Replace(raw, tc.from, tc.to, 1)))
		if err != nil {
			t.Fatal(err)
		}
		var got client.Status
		if err := json.Unmarshal(encode(t, reply.Status), &got); err != nil {
			t.Fatal(err)
		}
		v := got.Verify
		if v == nil || (v.AllowedTUNs == nil) != (tc.want == nil) || !slices.Equal(v.AllowedTUNs, tc.want) || !slices.Equal(v.TUNDevices, []string{"utun9"}) {
			t.Fatalf("projection for %q: %+v", tc.to, v)
		}
	}
}

func TestStatusAndLeaseContract(t *testing.T) {
	ctx := t.Context()
	const read = `exec "$cli" status --json`
	ok := fixture(t, "status")
	status, err := readerStub(t, ok, "status").Status(ctx)
	if err != nil || status.State != "healthy" || status.Verify == nil || !status.Verify.PFEnabled || status.Verify.ExpectedNetworks != 2 || !slices.Equal(status.Verify.TUNDevices, []string{"utun2"}) || status.CanResume {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	paused, err := stub(t, fixture(t, "pause"), `exec "$cli" pause --for 30m --json`).Pause(ctx, 30*time.Minute)
	if err != nil || paused.State != "paused" || !paused.CanResume || paused.ExpiresAt != "2026-12-11T02:00:00Z" || !slices.Equal(paused.Warnings, []string{"auto-resume timer could not be started"}) {
		t.Fatalf("pause=%+v err=%v", paused, err)
	}
	expired, err := readerStub(t, fixture(t, "expired"), "status").Status(ctx)
	if err != nil || expired.State != "degraded" || !expired.CanResume || expired.ExpiresAt != paused.ExpiresAt || len(expired.Issues) != 1 {
		t.Fatalf("expired=%+v err=%v", expired, err)
	}
	resumed, err := stub(t, ok, `"$cli" resume >/dev/null`+"\n"+read).Resume(ctx)
	if err != nil || resumed.State != "healthy" || resumed.CanResume {
		t.Fatalf("resume=%+v err=%v", resumed, err)
	}
	legacy := []byte(`{"state":"paused","summary":"manual pause","details":{"pause":{}},"new_field":true}`)
	manual, err := readerStub(t, legacy, "status").Status(ctx)
	if err != nil || !manual.CanResume || manual.ExpiresAt != "" {
		t.Fatalf("manual=%+v err=%v", manual, err)
	}
}

func TestWhitelistContract(t *testing.T) {
	ctx := t.Context()
	list, err := readerStub(t, fixture(t, "whitelist"), "show").List(ctx)
	if err != nil || list.Applied || !slices.Equal(list.Networks, []string{"192.0.2.12/32", "198.51.100.0/24"}) {
		t.Fatalf("show=%+v err=%v", list, err)
	}
	covered := []byte(`{"action":"add","networks":["198.51.100.0/24"],"applied":false,"already_covered":["198.51.100.21/32 (covered by 198.51.100.0/24)"]}`)
	h := stub(t, covered, `exec "$cli" whitelist add 198.51.100.21/32 --apply --json`)
	h.query = readerStub(t, fixture(t, "whitelist"), "show").query
	got, err := h.Add(ctx, " 198.51.100.21 ")
	if err != nil || got.Applied || got.Verified != nil || len(got.AlreadyCovered) != 1 || !slices.Equal(got.Networks, list.Networks) {
		t.Fatalf("add=%+v err=%v", got, err)
	}
	success := []byte(`{"action":"remove","networks":["192.0.2.12/32","2001:db8::/32"],"applied":true}`)
	h = stub(t, success, `exec "$cli" whitelist remove 198.51.100.0/24 --apply --json`)
	h.query = func(_ context.Context, action string) (reply, error) {
		if action == "status" {
			return statusReply(fixture(t, "status"))
		}
		return listReply([]byte(`{"action":"show","networks":["192.0.2.12/32","2001:db8::/32"],"applied":false,"sources":{"geoip_codes":["CN"],"custom_networks":["192.0.2.12/32"]}}`))
	}
	got, err = h.Remove(ctx, "198.51.100.0/24")
	if err != nil || !got.Applied || got.Verified == nil || got.Verified.State != "healthy" ||
		!slices.Equal(got.Networks, []string{"192.0.2.12/32"}) || !slices.Equal(got.GeoIPCodes, []string{"CN"}) {
		t.Fatalf("remove=%+v err=%v", got, err)
	}
}

func TestWhitelistReadbackFailure(t *testing.T) {
	const command = `exec "$cli" whitelist add 192.0.2.12/32 --apply --json`
	for _, failure := range []string{"show", "status"} {
		h := stub(t, []byte(`{"action":"add","networks":["192.0.2.12/32"],"applied":true}`), command)
		h.query = func(_ context.Context, action string) (reply, error) {
			if action == failure {
				return reply{}, client.ErrReaderUnavailable
			}
			if action == "show" {
				return listReply(fixture(t, "whitelist"))
			}
			return statusReply(fixture(t, "status"))
		}
		got, err := h.Add(t.Context(), "192.0.2.12")
		if !errors.Is(err, client.ErrAppliedUnverified) || !errors.Is(err, client.ErrReaderUnavailable) ||
			!got.Applied || got.Verified != nil || len(got.Networks) != 0 {
			t.Fatalf("%s readback: %+v, %v", failure, got, err)
		}
	}
	h := stub(t, []byte(`{"action":"add","networks":["192.0.2.0/24"],"applied":false,"already_covered":["192.0.2.12/32"]}`), command)
	h.query = func(_ context.Context, action string) (reply, error) {
		if action != "show" {
			t.Fatal(action)
		}
		return reply{}, client.ErrReaderUnavailable
	}
	got, err := h.Add(t.Context(), "192.0.2.12")
	if got.Applied || len(got.Networks) != 0 || !errors.Is(err, client.ErrReaderUnavailable) || errors.Is(err, client.ErrAppliedUnverified) {
		t.Fatalf("no-op readback: %+v, %v", got, err)
	}
}

func TestWhitelistSourceContract(t *testing.T) {
	res := policy.DirectWhitelistResult{Action: "show", Networks: []string{"192.0.2.0/24", "203.0.113.7/32"},
		Sources: &policy.WhitelistSources{GeoIPCodes: []string{"CN"}, CustomNetworks: []string{"203.0.113.7/32"}, GeoIPPreset: "loyalsoldier", GeoIPSHA256: strings.Repeat("b", 64), GeoIPStateSHA256: strings.Repeat("c", 64)}}
	read := func() (client.Whitelist, error) {
		return readerStub(t, encode(t, res), "show").List(t.Context())
	}
	list, err := read()
	if err != nil || !slices.Equal(list.GeoIPCodes, []string{"CN"}) || !slices.Equal(list.Networks, res.Sources.CustomNetworks) {
		t.Fatalf("grouped result: %+v, %v", list, err)
	}
	if list.UpdatePreset() != "loyalsoldier" || list.GeoIPSHA256 != res.Sources.GeoIPSHA256 || list.GeoIPStateSHA256 != res.Sources.GeoIPStateSHA256 {
		t.Fatalf("missing snapshot hints: %+v", list)
	}
	res.Sources.GeoIPPreset, res.Sources.GeoIPSHA256, res.Sources.GeoIPStateSHA256 = "/private/geoip.dat", "invalid", "invalid"
	if list, err := read(); err != nil || list.UpdatePreset() != "v2fly" || list.GeoIPPreset != "" || list.GeoIPSHA256 != "" || list.GeoIPStateSHA256 != "" {
		t.Fatalf("forwarded unchecked snapshot hints: %+v, %v", list, err)
	}
	res.Sources.CustomNetworks = []string{}
	if list, err := read(); err != nil || list.Networks == nil || len(list.Networks) != 0 {
		t.Fatalf("GeoIP-only result: %+v, %v", list, err)
	}
	for _, bad := range [][]string{nil, {"203.0.113.1/32"}, res.Networks} {
		res.Sources.CustomNetworks = bad
		if _, err := read(); err == nil {
			t.Fatalf("accepted custom entries %v", bad)
		}
	}
}

func TestNoPromptForInvalidInput(t *testing.T) {
	h := &Host{run: func(context.Context, string, string, ...string) ([]byte, error) {
		t.Fatal("invalid action requested authorization")
		return nil, nil
	}}
	for _, value := range []string{"", "192.0.2.3/24", "0.0.0.0/0", "192.0.2.3; id", "192.0.2.3\n$(id)", "192.0.2.12/32 --apply", "::1", "1.2.3.4//"} {
		if _, err := h.Add(t.Context(), value); !errors.Is(err, client.ErrInput) {
			t.Errorf("accepted %q", value)
		}
		if _, err := h.Remove(t.Context(), value); !errors.Is(err, client.ErrInput) {
			t.Errorf("accepted %q", value)
		}
	}
	for _, d := range []time.Duration{-time.Minute, 0, 90 * time.Second} {
		if _, err := h.Pause(t.Context(), d); !errors.Is(err, client.ErrMinutes) {
			t.Errorf("accepted %s", d)
		}
	}
	if _, err := h.authorized(t.Context(), request{action: "unknown"}); err == nil {
		t.Fatal("accepted arbitrary command")
	}
}

func TestAuthorizationFailuresAreNotRetried(t *testing.T) {
	for _, tc := range []struct {
		data         string
		runErr, want error
	}{
		{"clatch.cancelled\n", nil, client.ErrCancelled},
		{"", context.DeadlineExceeded, context.DeadlineExceeded},
		{"", context.Canceled, context.Canceled},
	} {
		calls := 0
		h := &Host{run: func(ctx context.Context, script, path string, args ...string) ([]byte, error) {
			calls++
			return []byte(tc.data), tc.runErr
		}}
		got, err := h.Pause(t.Context(), time.Minute)
		if calls != 1 || got.CanResume || !errors.Is(err, tc.want) {
			t.Fatalf("calls=%d status=%+v err=%v", calls, got, err)
		}
	}
}

func TestTouchIDAuthorization(t *testing.T) {
	// Probe before each valid request. Only the pre-prompt decision can
	// select the original administrator dialog.
	h := stub(t, fixture(t, "status"), `"$cli" resume >/dev/null`+"\n"+`exec "$cli" status --json`)
	admin := h.run
	probes, calls, dialogs := 0, 0, 0
	h.run = func(ctx context.Context, script, path string, args ...string) ([]byte, error) {
		if script == checkBiometry && path == "/usr/bin/osascript" && slices.Equal(args, []string{"-l", "JavaScript", "-"}) {
			probes++
			if probes == 1 {
				return []byte("false\n"), nil
			}
			return []byte("true\n"), nil
		}
		dialogs++
		return admin(ctx, script, path, args...)
	}
	h.touchID = func(ctx context.Context, script string) ([]byte, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok || script != preflight+`exec "$cli" whitelist add 192.0.2.1/32 --apply --json` {
			t.Fatalf("unexpected privileged operation: %s", script)
		}
		return nil, client.ErrTouchID
	}
	if _, err := h.Resume(t.Context()); err != nil || calls != 0 || dialogs != 1 {
		t.Fatalf("default authorization: %v", err)
	}
	if _, err := h.Add(t.Context(), "192.0.2.1; id"); !errors.Is(err, client.ErrInput) || calls != 0 || probes != 1 {
		t.Fatalf("invalid input: %v", err)
	}
	if _, err := h.Add(t.Context(), "192.0.2.1"); !errors.Is(err, client.ErrTouchID) || calls != 1 || dialogs != 1 || probes != 2 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestRejectsMalformedReports(t *testing.T) {
	for _, tc := range []struct {
		req  request
		data string
	}{
		{request{action: "status"}, `{"state":"healthy","summary":""}`},
		{request{action: "status"}, `{"state":"healthy","summary":"","details":{"verify":{"pf_enabled":false,"expected_networks":2}}}`},
		{request{action: "status"}, `{"state":"pending","summary":"","details":{"verify":{"pf_enabled":true}}}`},
		{request{action: "status"}, `{"state":"new","summary":""}`},
		{request{action: "status"}, `{"state":"degraded"}`},
		{request{action: "status"}, `{"state":"inactive","summary":"","mode":"single-arm"}`},
		{request{action: "status"}, `{"state":"unconfigured","summary":""} {}`},
		{request{action: "pause", duration: time.Minute}, `{"paused":true,"expires_at":"invalid"}`},
		{request{action: "pause", duration: time.Minute}, `{"paused":false,"expires_at":"2026-12-11T02:00:00Z"}`},
		{request{action: "show"}, `{"networks":["192.0.2.2/32"]}`},
		{request{action: "show"}, `{"applied":false,"networks":["invalid"]}`},
		{request{action: "show"}, `{"applied":true,"networks":["192.0.2.2/32"]}`},
		{request{action: "show"}, `{"applied":false,"networks":[]}`},
		{request{action: "remove", cidr: "192.0.2.12"}, `{"applied":false,"networks":["192.0.2.12/32"]}`},
	} {
		var err error
		switch tc.req.action {
		case "status":
			_, err = readerStub(t, []byte(tc.data), "status").Status(t.Context())
		case "show":
			_, err = readerStub(t, []byte(tc.data), "show").List(t.Context())
		default:
			command, cmdErr := tc.req.command()
			if cmdErr != nil {
				t.Fatal(cmdErr)
			}
			host := stub(t, []byte(tc.data), command)
			if tc.req.action == "pause" {
				_, err = host.readStatus(t.Context(), tc.req)
			} else {
				_, err = host.whitelist(t.Context(), tc.req)
			}
		}
		if err == nil {
			t.Errorf("accepted %s response %s", tc.req.action, tc.data)
		}
	}
}

func TestWatchServiceContract(t *testing.T) {
	for _, tc := range []struct {
		enable       bool
		action, want string
	}{
		{true, "enable-watch", "loaded"}, {false, "disable-watch", "absent"},
	} {
		cmd := `"$cli" install ` + tc.action + " >/dev/null\n" + `exec "$cli" status --json`
		raw := fixture(t, "status")
		status := roundTrip[engine.StatusReport](t, raw)
		status.Details["watch_service"] = tc.want
		got, err := stub(t, encode(t, status), cmd).SetWatchService(t.Context(), tc.enable)
		if err != nil || got.WatchService != tc.want || got.State != "healthy" {
			t.Fatalf("%+v: %v", got, err)
		}
		if _, err := stub(t, raw, cmd).SetWatchService(t.Context(), tc.enable); err == nil {
			t.Fatal("accepted missing verification")
		}
		status.Details["watch_service"] = "external"
		if _, err := stub(t, encode(t, status), cmd).SetWatchService(t.Context(), tc.enable); err == nil {
			t.Fatal("accepted mismatched job")
		}
	}
}
