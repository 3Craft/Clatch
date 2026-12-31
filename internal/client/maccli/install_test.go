package maccli

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/macos"
)

const (
	planDigest    = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	noConfig      = `{"state":"unconfigured","mode":"macos","summary":"missing"}`
	inactiveGuard = `{"state":"inactive","mode":"macos","summary":"inactive"}`
	trialGuard    = `{"state":"pending","mode":"macos","summary":"trial","details":{
		"verify":{"pf_enabled":true,"expected_networks":1},
		"pending":{"rollback_at":"2099-01-02T03:04:05Z","nonce":"private","config_path":"/private/path"}}}`
)

func testInput(step client.Action, value string) client.InstallInput {
	if step == client.KeepTrial || step == client.RollbackTrial {
		return client.InstallInput{Deadline: value}
	}
	return client.InstallInput{Servers: value}
}

func TestSetupPreviewUsesOnlyReader(t *testing.T) {
	h := readerStub(t, []byte(noConfig), "status")
	got, err := h.Setup(t.Context(), client.PlanInstall, testInput(client.PlanInstall, "192.0.2.9"))
	if err != nil || got.Status != nil || !strings.Contains(got.Summary, "192.0.2.9/32") {
		t.Fatalf("new configuration preview: %+v, %v", got, err)
	}
	if _, err := h.Setup(t.Context(), client.StartTrial, testInput(client.StartTrial, "192.0.2.99")); !errors.Is(err, client.ErrInput) {
		t.Fatalf("accepted a different remote address: %v", err)
	}
	plan := macos.PlanReport{PlanSHA256: planDigest, Mode: "macos", GuardMode: "pf-single-layer", Anchor: "custom.guard", DirectNetworks: 123, TUNDevices: []string{"utun1"}, SyntaxValid: true,
		Config: "/private/file", Actions: []string{"private action"}, Warnings: []string{"private warning"}}
	h.query = func(_ context.Context, action string) (reply, error) {
		switch action {
		case "status":
			return statusReply([]byte(inactiveGuard))
		case "plan":
			return planReply(encode(t, plan))
		default:
			t.Fatal(action)
			return reply{}, nil
		}
	}
	got, err = h.Setup(t.Context(), client.PlanInstall, testInput(client.PlanInstall, ""))
	if err != nil || got.Status != nil || strings.Contains(got.Summary, "private") || !strings.Contains(got.Summary, "123") || !strings.Contains(got.Summary, "utun1") {
		t.Fatalf("existing configuration preview: %+v, %v", got, err)
	}
	plan.SyntaxValid = false
	if _, err = h.Setup(t.Context(), client.PlanInstall, testInput(client.PlanInstall, "")); !errors.Is(err, client.ErrReaderQuery) {
		t.Fatal(err)
	}
}

func TestSetupGuardsBeforeAuthorization(t *testing.T) {
	h := &Host{}
	for _, input := range []string{"127.0.0.1", "::1", "198.18.0.1", "192.0.2.1/24", "192.0.2.1; id", "192.0.2.1\n--force"} {
		if _, err := h.Setup(t.Context(), client.StartTrial, testInput(client.StartTrial, input)); !errors.Is(err, client.ErrInput) {
			t.Errorf("accepted %q: %v", input, err)
		}
		if _, err := (request{action: "start-trial", proxyIPs: []string{input}}).command(); err == nil {
			t.Fatalf("unsafe command for %q", input)
		}
	}
	for _, input := range []string{"", "now", "2099-01-02T03:04:05Z; id", "2099-01-02T03:04:05Z\n--force"} {
		if _, err := (request{action: "rollback-trial", deadline: input}).command(); err == nil {
			t.Fatalf("unsafe deadline %q", input)
		}
	}
	for _, tc := range []struct {
		step          client.Action
		status, proxy string
	}{
		{client.StartTrial, noConfig, ""},
		{client.StartTrial, inactiveGuard, "192.0.2.9"},
		{client.StartTrial, string(fixture(t, "status")), ""},
		{client.StartTrial, trialGuard, ""},
		{client.KeepTrial, inactiveGuard, ""},
		{client.KeepTrial, strings.Replace(trialGuard, "2099", "2000", 1), ""},
		{client.RollbackTrial, string(fixture(t, "status")), ""},
		{client.RollbackTrial, noConfig, ""},
		{client.RollbackTrial, trialGuard, "192.0.2.9"},
		{client.KeepTrial, trialGuard, "2099-01-02T03:04:06Z"},
		{client.Pause, inactiveGuard, ""},
	} {
		h = readerStub(t, []byte(tc.status), "status")
		h.preview = &installPreview{input: testInput(tc.step, tc.proxy), Digest: planDigest}
		if _, err := h.Setup(t.Context(), tc.step, testInput(tc.step, tc.proxy)); err == nil {
			t.Fatalf("unexpected setup %+v", tc)
		}
	}
}

func TestSetupMutationsReturnVerifiedStatus(t *testing.T) {
	const status = `exec "$cli" status --json`
	const plan = `plan=$("$cli" install plan --json)
digest=$(printf '%s' "$plan" | /usr/bin/plutil -extract plan_sha256 raw -expect string -o - -)
`
	const trial = `"$cli" install apply --trial 600 --require-inactive --expect-plan "$digest" --json >/dev/null
` + status
	const init = `"$cli" init policy --networks 192.0.2.9/32 --output /etc/clatch/policy.json >/dev/null
"$cli" init macos --policy /etc/clatch/policy.json --output /etc/clatch/config.json >/dev/null
`
	for _, tc := range []struct {
		step                                client.Action
		before, after, proxy, script, state string
	}{
		{client.StartTrial, noConfig, trialGuard, "192.0.2.9", trialSupport(false, false, false) + checkNewConfig + init + plan + trial, "pending"},
		{client.StartTrial, inactiveGuard, trialGuard, "", trialSupport(false, false, false) + plan + `[ "$digest" = ` + planDigest + " ] || { echo \"PF installation plan changed\" >&2; exit 1; }\n" + trial, "pending"},
		{client.KeepTrial, trialGuard, string(fixture(t, "status")), "2099-01-02T03:04:05Z", `"$cli" install confirm --pending-until 2099-01-02T03:04:05Z --json >/dev/null` + "\n" + status, "healthy"},
		{client.RollbackTrial, trialGuard, inactiveGuard, "2099-01-02T03:04:05Z", `"$cli" install rollback --pending-until 2099-01-02T03:04:05Z --json >/dev/null` + "\n" + status, "inactive"},
	} {
		h := stub(t, []byte(tc.after), tc.script)
		h.query = func(_ context.Context, action string) (reply, error) {
			if action == "plan" {
				return reply{Plan: &installPreview{Summary: "PF", Digest: planDigest}}, nil
			}
			return statusReply([]byte(tc.before))
		}
		preview := func() {
			t.Helper()
			if tc.step == client.StartTrial {
				if _, err := h.Setup(t.Context(), tc.step, testInput(tc.step, tc.proxy)); !errors.Is(err, client.ErrInput) {
					t.Fatalf("started without a fresh preview: %v", err)
				}
				if _, err := h.Setup(t.Context(), client.PlanInstall, testInput(client.PlanInstall, tc.proxy)); err != nil {
					t.Fatal(err)
				}
			}
		}
		preview()
		got, err := h.Setup(t.Context(), tc.step, testInput(tc.step, tc.proxy))
		if err != nil || got.Status == nil || got.Status.State != tc.state || got.Status.CanResume {
			t.Fatalf("step %v: %+v, %v", tc.step, got, err)
		}
		if tc.step == client.StartTrial && (got.Status.ExpiresAt != "2099-01-02T03:04:05Z" || strings.Contains(string(encode(t, got.Status)), "private")) {
			t.Fatalf("pending trial projection: %+v", got.Status)
		}
		h.run = stub(t, []byte(tc.before), tc.script).run
		preview()
		if _, err := h.Setup(t.Context(), tc.step, testInput(tc.step, tc.proxy)); !errors.Is(err, client.ErrReaderQuery) {
			t.Fatalf("accepted unchanged status after %v: %v", tc.step, err)
		}
	}
}

func TestFailedPFTrialAllowsOnlyRecovery(t *testing.T) {
	for _, state := range []string{"inactive", "degraded"} {
		report := strings.Replace(trialGuard, `"state":"pending"`, `"state":"`+state+`"`, 1)
		got, err := decodeStatus([]byte(report))
		if err != nil || got.State != "pending" || got.Verify != nil || got.ExpiresAt == "" {
			t.Fatal(got, err)
		}
		st := client.State{Mac: true, Installer: true, Status: got}
		if st.Can(client.KeepTrial) || st.Can(client.PlanInstall) || st.Can(client.Pause) || !st.Can(client.RollbackTrial) {
			t.Fatal(st)
		}
	}
}

func TestFlClashTrialSelector(t *testing.T) {
	h := readerStub(t, []byte(noConfig), "status")
	active := true
	h.flClashTUN = func() (bool, error) { return active, nil }
	answer := "28.0.0.42"
	h.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(answer)}, nil
	}
	input := client.InstallInput{Servers: "node.example.org"}
	for _, v := range []client.InstallInput{input, {Servers: answer}} {
		if _, err := h.Setup(t.Context(), client.PlanInstall, v); !errors.Is(err, client.ErrFlClashFakeIP) || h.preview != nil {
			t.Fatalf("fake address accepted: %v", err)
		}
	}
	answer = "1.1.1.1"
	got, err := h.Setup(t.Context(), client.PlanInstall, input)
	if err != nil || !strings.Contains(got.Summary, "FlClash TUN 28.0.0.0/32") {
		t.Fatal(got, err)
	}
	r := request{action: "start-trial", proxyIPs: h.preview.ips, flClash: h.preview.flClash}
	script, err := r.command()
	if err != nil || !strings.Contains(script, "init policy --networks 1.1.1.1/32 --output") || !strings.Contains(script, "init macos --tun-cidr 28.0.0.0/32 --policy") {
		t.Fatal(script, err)
	}
	active = false
	if _, err := h.Setup(t.Context(), client.StartTrial, input); !errors.Is(err, client.ErrSetupTUN) {
		t.Fatal(err)
	}
	r.flClash = false
	if script, err := r.command(); err != nil || strings.Contains(script, "--tun-cidr") {
		t.Fatal(script, err)
	}
}

func TestSavedTrialSelection(t *testing.T) {
	ctx := t.Context()
	source := inactiveGuard
	plan := macos.PlanReport{
		PlanSHA256: planDigest, Mode: "macos", GuardMode: "pf-single-layer", Anchor: "custom.guard",
		DirectNetworks: 1, DirectCIDRs: []string{"9.9.9.9/32"}, TUNDevices: []string{"utun1"}, SyntaxValid: true,
	}
	lookups, prompts := 0, 0
	h := &Host{
		query: func(_ context.Context, action string) (reply, error) {
			switch action {
			case "status":
				return statusReply([]byte(source))
			case "plan":
				return planReply(encode(t, plan))
			default:
				t.Fatalf("unexpected query %s", action)
				return reply{}, nil
			}
		},
		lookup: func(_ context.Context, network, name string) ([]netip.Addr, error) {
			lookups++
			if network != "ip4" || name != "node.example.org." {
				return nil, errors.New("unexpected DNS request")
			}
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		},
	}
	old := true
	h.run = func(_ context.Context, script, path string, _ ...string) ([]byte, error) {
		if path == "/usr/bin/env" && script == preflight+trialSupport(true, false, false) {
			if old {
				return nil, errors.New("Update Clatch CLI for guarded trials")
			}
			return nil, nil
		}
		if script == checkBiometry {
			return []byte("true"), nil
		}
		t.Fatal("unexpected command", path)
		return nil, nil
	}
	h.touchID = func(_ context.Context, command string) ([]byte, error) {
		prompts++
		if strings.Contains(command, "init ") || strings.Contains(command, "--force") ||
			!strings.Contains(command, planDigest) || !strings.Contains(command, "--require-inactive --expect-plan \"$digest\" --add-server-ips 1.1.1.1,8.8.8.8 --json") {
			t.Fatal(command)
		}
		source = trialGuard
		return []byte("lost receipt"), nil
	}
	input := client.InstallInput{Servers: "node.example.org,8.8.8.8", AddToSaved: true}
	preview := func() {
		t.Helper()
		r, err := h.Setup(ctx, client.PlanInstall, input)
		if err != nil || !strings.Contains(r.Summary, "9.9.9.9/32\n+ 1.1.1.1/32, 8.8.8.8/32") {
			t.Fatal(r, err)
		}
	}
	preview()
	if r, err := h.Setup(ctx, client.StartTrial, input); !errors.Is(err, client.ErrSetupCLI) || r.Status == nil || r.Status.State != "inactive" || prompts != 0 {
		t.Fatal("old component should stop before authorization", r, err, prompts)
	}
	old = false
	preview()
	source = noConfig
	if _, err := h.Setup(ctx, client.StartTrial, input); !errors.Is(err, client.ErrSetupChanged) || prompts != 0 {
		t.Fatal("replaced missing configuration", err)
	}
	source = inactiveGuard
	preview()
	r, err := h.Setup(ctx, client.StartTrial, input)
	if !errors.Is(err, client.ErrTrialStatus) || r.Status == nil || r.Status.State != "pending" || r.Status.ExpiresAt == "" || prompts != 1 || lookups != 3 {
		t.Fatal("lost rollback controls, repeated mutation or repeated DNS", r, err, prompts, lookups)
	}
	if _, err = h.Setup(ctx, client.StartTrial, input); !errors.Is(err, client.ErrInput) || prompts != 1 {
		t.Fatal("replayed a consumed preview")
	}
	plan.DirectCIDRs = []string{"malformed"}
	if _, err := planReply(encode(t, plan)); !errors.Is(err, client.ErrReaderQuery) {
		t.Fatal("unvalidated network in preview")
	}
}
