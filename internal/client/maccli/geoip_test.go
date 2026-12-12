package maccli

import (
	"context"
	"crypto/sha256"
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
					!strings.HasSuffix(script, `exec "$cli" whitelist refresh --geoip "$file" --geoip-code CN --sha256 `+digest+" --expect-geoip-state "+stateDigest+" --apply --json") ||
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
			selection := client.GeoIPSelection{Preset: tc.preset, StateSHA256: stateDigest}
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
			case "applied":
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
