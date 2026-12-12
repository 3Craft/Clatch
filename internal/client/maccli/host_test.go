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

func TestStatusAndLeaseContract(t *testing.T) {
	ctx := t.Context()
	const read = `exec "$cli" status --json`
	ok := fixture(t, "status")
	status, err := stub(t, ok, read).Status(ctx)
	if err != nil || status.State != "healthy" || status.Verify == nil || !status.Verify.PFEnabled || status.Verify.ExpectedNetworks != 2 || !slices.Equal(status.Verify.TUNDevices, []string{"utun2"}) || status.CanResume {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	paused, err := stub(t, fixture(t, "pause"), `exec "$cli" pause --for 30m --json`).Pause(ctx, 30*time.Minute)
	if err != nil || paused.State != "paused" || !paused.CanResume || paused.ExpiresAt != "2026-12-11T02:00:00Z" || !slices.Equal(paused.Warnings, []string{"auto-resume timer could not be started"}) {
		t.Fatalf("pause=%+v err=%v", paused, err)
	}
	expired, err := stub(t, fixture(t, "expired"), read).Status(ctx)
	if err != nil || expired.State != "degraded" || !expired.CanResume || expired.ExpiresAt != paused.ExpiresAt || len(expired.Issues) != 1 {
		t.Fatalf("expired=%+v err=%v", expired, err)
	}
	resumed, err := stub(t, ok, `"$cli" resume >/dev/null`+"\n"+read).Resume(ctx)
	if err != nil || resumed.State != "healthy" || resumed.CanResume {
		t.Fatalf("resume=%+v err=%v", resumed, err)
	}
	legacy := []byte(`{"state":"paused","summary":"manual pause","details":{"pause":{}},"new_field":true}`)
	manual, err := stub(t, legacy, read).Status(ctx)
	if err != nil || !manual.CanResume || manual.ExpiresAt != "" {
		t.Fatalf("manual=%+v err=%v", manual, err)
	}
}

func TestWhitelistContract(t *testing.T) {
	ctx := t.Context()
	list, err := stub(t, fixture(t, "whitelist"), `exec "$cli" whitelist show --all --json`).List(ctx)
	if err != nil || list.Applied || !slices.Equal(list.Networks, []string{"192.0.2.12/32", "198.51.100.0/24"}) {
		t.Fatalf("show=%+v err=%v", list, err)
	}
	covered := []byte(`{"action":"add","networks":["198.51.100.0/24"],"applied":false,"already_covered":["198.51.100.21/32 (covered by 198.51.100.0/24)"]}`)
	got, err := stub(t, covered, `exec "$cli" whitelist add 198.51.100.21/32 --apply --json`).Add(ctx, " 198.51.100.21 ")
	if err != nil || got.Applied || len(got.AlreadyCovered) != 1 {
		t.Fatalf("add=%+v err=%v", got, err)
	}
	success := []byte(`{"action":"remove","networks":["192.0.2.12/32","2001:db8::/32"],"applied":true}`)
	got, err = stub(t, success, `exec "$cli" whitelist remove 198.51.100.0/24 --apply --json`).Remove(ctx, "198.51.100.0/24")
	if err != nil || !got.Applied || len(got.Networks) != 2 {
		t.Fatalf("remove=%+v err=%v", got, err)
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
		command, err := tc.req.command()
		if err != nil {
			t.Fatal(err)
		}
		host := stub(t, []byte(tc.data), command)
		switch tc.req.action {
		case "status", "pause":
			_, err = host.readStatus(t.Context(), tc.req)
		default:
			_, err = host.whitelist(t.Context(), tc.req)
		}
		if err == nil {
			t.Errorf("accepted %s response %s", tc.req.action, tc.data)
		}
	}
}
