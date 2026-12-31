package maccli

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

type geoIPTransport func(*http.Request) (*http.Response, error)

func (f geoIPTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGeoIPUpdateAuthorizesOnlyVerifiedChanges(t *testing.T) {
	const data = "test dataset"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	stateDigest := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, preset string
		wantPrompt   bool
	}{
		{"applied", "v2fly", true},
		{"first import", "v2fly", true},
		{"concurrent import", "v2fly", false},
		{"cancelled", "loyalsoldier", true},
		{"unchanged", "v2fly", false},
		{"checksum mismatch", "v2fly", false},
		{"regions changed", "v2fly", false},
		{"source changed", "loyalsoldier", false},
		{"snapshot changed", "v2fly", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && tc.wantPrompt {
				t.Skip("stages a file in the Mac temporary directory")
			}
			expected := stateDigest
			if tc.name == "first import" || tc.name == "concurrent import" {
				expected = policy.AbsentGeoIPState
			}
			var staged string
			requests, phases, prompts := 0, 0, 0
			h := &Host{httpClient: &http.Client{Transport: geoIPTransport(func(r *http.Request) (*http.Response, error) {
				requests++
				if r.URL.Scheme != "https" || r.URL.Host != "github.com" || !strings.HasPrefix(strings.ToLower(r.URL.Path), "/"+tc.preset+"/") {
					t.Fatalf("unexpected URL %v", r.URL)
				}
				body := data
				switch {
				case requests == 1 && strings.HasSuffix(r.URL.Path, "/geoip.dat.sha256sum"):
					body = digest + "  geoip.dat"
				case requests == 2 && strings.HasSuffix(r.URL.Path, "/geoip.dat"):
					if tc.name == "checksum mismatch" {
						body = "corrupt"
					}
				default:
					t.Fatalf("unexpected download %d %v", requests, r.URL)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			h.query = func(_ context.Context, action string) (reply, error) {
				if action != "show" || requests != 2 || tc.name == "checksum mismatch" {
					t.Fatal("unexpected reader query")
				}
				list := client.Whitelist{Networks: []string{}, GeoIPCodes: []string{"CN"}, GeoIPPreset: tc.preset, GeoIPStateSHA256: stateDigest}
				switch tc.name {
				case "first import":
					list = client.Whitelist{Networks: []string{"1.1.1.1/32"}}
				case "unchanged":
					list.GeoIPSHA256 = digest
				case "regions changed":
					list.GeoIPCodes = []string{"CN", "JP"}
				case "source changed":
					list.GeoIPPreset = "v2fly"
				case "snapshot changed":
					list.GeoIPStateSHA256 = strings.Repeat("c", 64)
				}
				return reply{List: &list}, nil
			}
			h.run = func(_ context.Context, script, path string, args ...string) ([]byte, error) {
				if !tc.wantPrompt || phases != 1 || script != checkBiometry {
					t.Fatal("unexpected authorization attempt")
				}
				return []byte("true"), nil
			}
			h.touchID = func(_ context.Context, script string) ([]byte, error) {
				prompts++
				command, ok := strings.CutPrefix(script, preflight+"file=")
				staged, _, _ = strings.Cut(command, "\n")
				if !ok || geoip.StagedPreset(staged) != tc.preset ||
					!strings.HasSuffix(script, `exec "$cli" whitelist refresh --geoip "$file" --geoip-code CN --sha256 `+digest+" --expect-geoip-state "+expected+" --apply --json") ||
					strings.Contains(script, "--force") {
					t.Fatalf("unexpected privileged command %q", script)
				}
				info, err := os.Lstat(staged)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
					t.Fatalf("unsafe staging file: %v, %v", info, err)
				}
				if raw, err := os.ReadFile(staged); err != nil || string(raw) != data {
					t.Fatalf("wrong staged bytes: %q %v", raw, err)
				}
				if tc.name == "cancelled" {
					return nil, client.ErrTouchID
				}
				return encode(t, policy.GeoIPRefreshResult{
					Action: "refresh", Codes: []string{"CN"}, Applied: true, GeoIPSHA256: digest, SHA256Verified: true,
					Guardrails: policy.GeoIPGuardrailReport{Passed: true}, Reload: &policy.ReloadResult{PFApplied: true},
					GeoIPAdded: 5, GeoIPRemoved: 3,
				}), nil
			}
			selection := client.GeoIPSelection{Preset: tc.preset, StateSHA256: expected}
			got, err := h.UpdateGeoIP(t.Context(), selection, func() { phases++ })
			if requests != 2 || prompts != phases || prompts > 1 || (prompts == 1) != tc.wantPrompt {
				t.Fatalf("requests=%d phases=%d prompts=%d err=%v", requests, phases, prompts, err)
			}
			if staged != "" {
				if _, err := os.Stat(staged); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("staged file left behind: %v", err)
				}
			}
			switch tc.name {
			case "applied", "first import":
				if err != nil || got != (client.GeoIPResult{Applied: true, Added: 5, Removed: 3}) {
					t.Fatalf("result=%+v err=%v", got, err)
				}
			case "unchanged":
				if err != nil || got.Applied {
					t.Fatalf("unexpected change: %+v, %v", got, err)
				}
			case "cancelled":
				if !errors.Is(err, client.ErrTouchID) {
					t.Fatal(err)
				}
			case "checksum mismatch":
				if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, client.ErrGeoIPChanged) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestGeoIPCommandAndReceipt(t *testing.T) {
	digest := strings.Repeat("a", 64)
	const file = "/tmp/clatch-geoip-v2fly-42"
	for _, path := range []string{"/etc/clatch/config.json", file + ";id", file + "\n", file + "/../123", "/tmp/clatch-geoip-x-42"} {
		if _, err := geoIPCommand(path, digest, digest); err == nil {
			t.Errorf("accepted path %q", path)
		}
	}
	if _, err := geoIPCommand(file, digest[:61]+";id", digest); err == nil {
		t.Fatal("accepted invalid digest")
	}
	if _, err := geoIPCommand(file, digest, digest[:61]+";id"); err == nil {
		t.Fatal("accepted invalid snapshot digest")
	}
	r := policy.GeoIPRefreshResult{Action: "refresh", Codes: []string{"CN"}, Unchanged: true, GeoIPSHA256: digest, SHA256Verified: true, Guardrails: policy.GeoIPGuardrailReport{Passed: true}}
	if got, err := decodeGeoIP(encode(t, r), digest); err != nil || got.Applied {
		t.Fatalf("invalid unchanged receipt: %+v %v", got, err)
	}
	checkInvalid := func() {
		t.Helper()
		if _, err := decodeGeoIP(encode(t, r), digest); err == nil {
			t.Fatalf("accepted invalid receipt %+v", r)
		}
	}
	r.Unchanged = false
	checkInvalid()
	r.Applied = true
	checkInvalid()
	r.Reload = &policy.ReloadResult{PFApplied: true}
	r.GeoIPSHA256 = strings.Repeat("b", 64)
	checkInvalid()
	r.GeoIPSHA256 = digest
	r.SHA256Verified = false
	checkInvalid()
	r.SHA256Verified = true
	r.Codes = []string{"JP"}
	checkInvalid()
}

func TestNewMacPreviewPinsServersAndGeoIP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses the Mac temporary directory")
	}
	// Minimal GeoIP protobuf containing 1000 nonadjacent /24s.
	group := []byte{10, 2, 'C', 'N'}
	for i := range 1000 {
		group = append(group, 18, 8, 10, 4, 110, byte(i>>7), byte(i*2), 0, 16, 24)
	}
	data := append(binary.AppendUvarint([]byte{10}, uint64(len(group))), group...)
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	h := readerStub(t, []byte(noConfig), "status")
	requests := 0
	h.httpClient = &http.Client{Transport: geoIPTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		body := string(data)
		if strings.HasSuffix(r.URL.Path, ".sha256sum") {
			body = digest + "  geoip.dat"
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	input := client.InstallInput{Servers: "8.8.8.8,1.1.1.1,8.8.8.8", GeoIPCN: true}
	preview := func() {
		t.Helper()
		result, err := h.Setup(t.Context(), client.PlanInstall, input)
		if err != nil || !strings.Contains(result.Summary, "1.1.1.1/32, 8.8.8.8/32") || !strings.Contains(result.Summary, "GeoIP CN · V2Fly · IPv4 CIDR × 1000") {
			t.Fatal(result, err)
		}
	}
	preview()
	changed := input
	changed.GeoIPCN = false
	if _, err := h.Setup(t.Context(), client.StartTrial, changed); !errors.Is(err, client.ErrInput) {
		t.Fatal("accepted a change after preview", err)
	}
	preview()
	h.DiscardPreview()
	if _, err := h.Setup(t.Context(), client.StartTrial, input); !errors.Is(err, client.ErrInput) {
		t.Fatal("replayed cancelled preview", err)
	}
	preview()
	before := requests
	h.run = func(_ context.Context, script, path string, args ...string) ([]byte, error) {
		if path == "/usr/bin/env" && script == preflight+trialSupport(false, true, false) {
			return nil, nil
		}
		if script != checkBiometry {
			t.Fatal(script)
		}
		return []byte("true"), nil
	}
	var staged string
	h.touchID = func(_ context.Context, script string) ([]byte, error) {
		_, rest, ok := strings.Cut(script, "init policy --networks 1.1.1.1/32,8.8.8.8/32 --geoip ")
		staged, rest, _ = strings.Cut(rest, " ")
		if !ok || geoip.StagedPreset(staged) != "v2fly" || !strings.HasPrefix(rest, "--geoip-code CN --geoip-sha256 "+digest+" --output ") {
			t.Fatal(script)
		}
		raw, err := os.ReadFile(staged)
		if err != nil || string(raw) != string(data) {
			t.Fatal("wrong staging data", err)
		}
		return []byte(trialGuard), nil
	}
	if _, err := h.Setup(t.Context(), client.StartTrial, input); err != nil || before != requests {
		t.Fatal("trial did not reuse verified bytes", err)
	}
	if _, err := os.Stat(staged); staged == "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staging cleanup", staged, err)
	}
	data[0] = 0
	if _, err := h.Setup(t.Context(), client.PlanInstall, input); !errors.Is(err, client.ErrSetupGeoIP) || h.preview != nil {
		t.Fatal("invalid checksum created a preview", err)
	}
}

func TestSavedGeoIPAndResetRequireReviewedChoices(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses the Mac temporary directory")
	}
	group := []byte{10, 2, 'C', 'N'}
	for i := range 1000 {
		group = append(group, 18, 8, 10, 4, 110, byte(i>>7), byte(i*2), 0, 16, 24)
	}
	data := append(binary.AppendUvarint([]byte{10}, uint64(len(group))), group...)
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	managed := false
	requests := 0
	h := &Host{query: func(_ context.Context, action string) (reply, error) {
		switch action {
		case "status":
			return reply{Status: &client.Status{State: "inactive", WatchService: "absent", Verify: &client.Verification{TUNDevices: []string{"utun1"}}}}, nil
		case "plan":
			return reply{Plan: &installPreview{Summary: "PF", Digest: planDigest}}, nil
		case "show":
			w := client.Whitelist{Networks: []string{"9.9.9.9/32"}}
			if managed {
				w.GeoIPCodes = []string{"CN"}
			}
			return reply{List: &w}, nil
		}
		t.Fatal(action)
		return reply{}, nil
	}}
	h.httpClient = &http.Client{Transport: geoIPTransport(func(r *http.Request) (*http.Response, error) {
		requests++
		body := string(data)
		if strings.HasSuffix(r.URL.Path, ".sha256sum") {
			body = digest + "  geoip.dat"
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	for _, in := range []client.InstallInput{{AddToSaved: true, GeoIPCN: true}, {AddToSaved: true, GeoIPCN: true, Servers: "8.8.8.8"}, {ResetPolicy: true, GeoIPCN: true, Servers: "1.1.1.1"}} {
		managed = in.ResetPolicy
		r, err := h.Setup(t.Context(), client.PlanInstall, in)
		if err != nil || !strings.Contains(r.Summary, "GeoIP CN") || strings.Contains(r.Summary, "→") != in.ResetPolicy {
			t.Fatal(r, err)
		}
		before := requests
		h.run = func(_ context.Context, script, path string, _ ...string) ([]byte, error) {
			if path == "/usr/bin/env" && strings.Contains(script, "--add-geoip-cn") && strings.Contains(script, "--reset-policy") == in.ResetPolicy {
				return nil, nil
			}
			if script == checkBiometry {
				return []byte("true"), nil
			}
			t.Fatal("missing preflight", path)
			return nil, nil
		}
		h.touchID = func(_ context.Context, script string) ([]byte, error) {
			_, args, ok := strings.Cut(script, "install apply --trial 600 --require-inactive --expect-plan")
			if !ok || strings.Contains(script, "init policy") || !strings.Contains(args, "--add-geoip-cn ") || !strings.Contains(args, digest) || strings.Contains(args, "--reset-policy") != in.ResetPolicy || strings.Contains(args, "--add-server-ips") != (in.Servers != "") {
				t.Fatal(args)
			}
			return []byte(trialGuard), nil
		}
		if _, err := h.Setup(t.Context(), client.StartTrial, in); err != nil || requests != before {
			t.Fatal("selection changed", err)
		}
	}
	before := requests
	if _, err := h.Setup(t.Context(), client.PlanInstall, client.InstallInput{AddToSaved: true, GeoIPCN: true}); !errors.Is(err, client.ErrGeoIPChanged) || requests != before {
		t.Fatal("replaced existing GeoIP", err)
	}
	for _, in := range []client.InstallInput{{ResetPolicy: true}, {ResetPolicy: true, AddToSaved: true, Servers: "8.8.8.8"}} {
		if _, err := h.Setup(t.Context(), client.PlanInstall, in); !errors.Is(err, client.ErrInput) {
			t.Fatal(in, err)
		}
	}
}
