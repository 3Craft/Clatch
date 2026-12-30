package policy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func buildTestGeoIPDat(groups map[string][]netip.Prefix) []byte {
	appendVarint := func(dst []byte, v uint64) []byte {
		var buf [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(buf[:], v)
		return append(dst, buf[:n]...)
	}
	appendBytesField := func(dst []byte, fieldNum uint64, body []byte) []byte {
		dst = appendVarint(dst, (fieldNum<<3)|2)
		dst = appendVarint(dst, uint64(len(body)))
		return append(dst, body...)
	}
	var out []byte
	codes := make([]string, 0, len(groups))
	for k := range groups {
		codes = append(codes, k)
	}
	slices.Sort(codes)
	for _, code := range codes {
		var entry []byte
		entry = appendBytesField(entry, 1, []byte(code))
		for _, p := range groups[code] {
			var cidr []byte
			addrBytes := p.Addr().AsSlice()
			cidr = appendBytesField(cidr, 1, addrBytes)
			cidr = appendVarint(cidr, (2<<3)|0)
			cidr = appendVarint(cidr, uint64(p.Bits()))
			entry = appendBytesField(entry, 2, cidr)
		}
		out = appendBytesField(out, 1, entry)
	}
	return out
}

func makeSyntheticCNPrefixes(startIdx, count int) []netip.Prefix {
	out := make([]netip.Prefix, 0, count)
	for i := range count {
		idx := startIdx + i
		// Generate distinct non-adjacent /24s inside 110.0.0.0/8 - 119.0.0.0/8 (step by 2 so they don't merge)
		val := idx * 2
		b1 := byte(110 + (val >> 16))
		b2 := byte((val >> 8) & 0xff)
		b3 := byte(val & 0xff)
		addr := netip.AddrFrom4([4]byte{b1, b2, b3, 0})
		out = append(out, netip.PrefixFrom(addr, 24))
	}
	return out
}

func TestGeoIPRefreshPreservesCustomAndUpdatesStale(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["10.208.0.0/24","198.51.100.10/32","203.0.113.50/32"]}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// v1: 1200 synthetic CN /24s
	cnV1 := makeSyntheticCNPrefixes(0, 1200)
	datV1 := buildTestGeoIPDat(map[string][]netip.Prefix{"CN": cnV1})
	datV1Path := filepath.Join(dir, "geoip-v1.dat")
	if err := os.WriteFile(datV1Path, datV1, 0600); err != nil {
		t.Fatal(err)
	}

	// Dry-run first must not mutate disk
	preview, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		GeoIPPath: datV1Path,
		Codes:     []string{"CN"},
		Apply:     false,
	}, nil)
	if err != nil {
		t.Fatalf("dry-run refresh failed: %v", err)
	}
	if preview.Applied || preview.NewGeoIP != 1200 || preview.PreservedCustom != 3 || preview.TotalNetworks != 1203 {
		t.Fatalf("unexpected dry-run result: %+v", preview)
	}
	if _, err := os.Stat(GeoIPStatePath(polPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run should not write state file")
	}

	// Apply v1
	reloaded := 0
	res1, err := RefreshPolicyFileGeoIP(context.Background(), polPath, []netip.Prefix{netip.MustParsePrefix("10.208.0.0/24")}, GeoIPRefreshRequest{
		ConfigPath: "/etc/clatch/config.json",
		GeoIPPath:  datV1Path,
		Apply:      true,
	}, func(string) (ReloadResult, error) {
		reloaded++
		return ReloadResult{NFTApplied: true}, nil
	})
	if err != nil || !res1.Applied || reloaded != 1 || res1.TotalNetworks != 1203 {
		t.Fatalf("apply v1 failed: res=%+v reloaded=%d err=%v", res1, reloaded, err)
	}

	shown, err := ManagePolicyFileWhitelist(DirectWhitelistRequest{Action: "show"}, polPath, nil)
	if err != nil || len(shown.Networks) != 1203 || shown.Sources == nil ||
		!slices.Equal(shown.Sources.GeoIPCodes, []string{"CN"}) ||
		!slices.Equal(shown.Sources.CustomNetworks, []string{"10.208.0.0/24", "198.51.100.10/32", "203.0.113.50/32"}) {
		t.Fatalf("whitelist grouping after refresh: %+v, %v", shown.Sources, err)
	}

	// Re-applying identical geoip.dat is unchanged and skips reload
	resSame, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		GeoIPPath: datV1Path,
		Apply:     true,
	}, func(string) (ReloadResult, error) {
		reloaded++
		return ReloadResult{}, nil
	})
	if err != nil || !resSame.Unchanged || reloaded != 1 {
		t.Fatalf("expected unchanged on identical geoip.dat: res=%+v reloaded=%d err=%v", resSame, reloaded, err)
	}

	// Operator manually adds a new custom node IP via whitelist add
	if added, err := ManagePolicyFileWhitelist(DirectWhitelistRequest{
		Action: "add", Inputs: []string{"198.51.100.77/32"}, Apply: true,
	}, polPath, nil); err != nil || added.Sources == nil || len(added.Sources.CustomNetworks) != 4 {
		t.Fatalf("add custom node failed: %+v, %v", added.Sources, err)
	}

	// v2: shift by 50 entries (removes 50 old CN, adds 50 new CN; churn = 100/1200 = 8.3% < 35%)
	cnV2 := makeSyntheticCNPrefixes(50, 1200)
	datV2 := buildTestGeoIPDat(map[string][]netip.Prefix{"CN": cnV2})
	datV2Path := filepath.Join(dir, "geoip-v2.dat")
	if err := os.WriteFile(datV2Path, datV2, 0600); err != nil {
		t.Fatal(err)
	}

	res2, err := RefreshPolicyFileGeoIP(context.Background(), polPath, []netip.Prefix{netip.MustParsePrefix("10.208.0.0/24")}, GeoIPRefreshRequest{
		GeoIPPath: datV2Path,
		Apply:     true,
	}, func(string) (ReloadResult, error) {
		reloaded++
		return ReloadResult{NFTApplied: true}, nil
	})
	if err != nil || !res2.Applied || reloaded != 2 {
		t.Fatalf("apply v2 failed: res=%+v err=%v", res2, err)
	}
	if res2.PreservedCustom != 4 || res2.GeoIPAdded != 50 || res2.GeoIPRemoved != 50 || res2.TotalNetworks != 1204 {
		t.Fatalf("unexpected v2 refresh counts: %+v", res2)
	}
	updated, err := ReadSource(polPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, mustKeep := range []string{"10.208.0.0/24", "198.51.100.10/32", "198.51.100.77/32", "203.0.113.50/32"} {
		if !slices.Contains(updated.Networks, mustKeep) {
			t.Fatalf("custom entry %s was lost during refresh!", mustKeep)
		}
	}
	// Stale CN entry #0 must be removed
	if slices.Contains(updated.Networks, cnV1[0].String()) {
		t.Fatalf("stale CN entry %s should have been removed during v2 refresh", cnV1[0])
	}
	if _, ok := updated.Metadata["geoip"]; !ok {
		t.Fatalf("expected metadata.geoip in updated policy.json: %+v", updated.Metadata)
	}
}

func TestGeoIPRefreshRejectsStaleConfirmation(t *testing.T) {
	_, path := setupRoutedFixture(t, `["192.0.2.1/32"]`)
	data := buildTestGeoIPDat(map[string][]netip.Prefix{
		"CN": makeSyntheticCNPrefixes(0, 1200),
		"JP": makeSyntheticCNPrefixes(1200, 1),
	})
	file := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	req := GeoIPRefreshRequest{GeoIPPath: file, Apply: true}
	refresh := func(req GeoIPRefreshRequest) {
		t.Helper()
		if _, err := RefreshPolicyFileGeoIP(t.Context(), path, nil, req, nil); err != nil {
			t.Fatal(err)
		}
	}
	first := req
	first.ExpectStateHash = AbsentGeoIPState
	refresh(first)
	if _, err := RefreshPolicyFileGeoIP(t.Context(), path, nil, first, nil); err == nil {
		t.Fatal("second first-import attempt replaced the snapshot")
	}
	shown, err := ManagePolicyFileWhitelist(DirectWhitelistRequest{Action: "show"}, path, nil)
	if err != nil || shown.Sources == nil || shown.Sources.GeoIPStateSHA256 == "" {
		t.Fatalf("missing GeoIP snapshot digest: %+v %v", shown, err)
	}
	confirmed := req
	confirmed.ExpectStateHash = shown.Sources.GeoIPStateSHA256
	refresh(confirmed)

	// Another refresh adds a region while the menu waits for authorization.
	// The dataset SHA-256 is unchanged and the churn guard would allow this.
	req.Codes = []string{"CN", "JP"}
	refresh(req)
	read := func(file string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	policy, state := read(path), read(GeoIPStatePath(path))
	_, err = RefreshPolicyFileGeoIP(t.Context(), path, nil, confirmed, func(string) (ReloadResult, error) {
		t.Fatal("stale update reached the live guard")
		return ReloadResult{}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "GeoIP state changed") || read(path) != policy || read(GeoIPStatePath(path)) != state {
		t.Fatalf("stale update did not leave both files untouched: %v", err)
	}
}

func TestGeoIPRefreshGuardrailsAndRollback(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["10.208.0.0/24","198.51.100.10/32"]}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Guardrail: poisoned broad supernet (/1) rejected
	poisoned := append(makeSyntheticCNPrefixes(0, 1100), netip.MustParsePrefix("0.0.0.0/1"))
	poisonPath := filepath.Join(dir, "poison.dat")
	if err := os.WriteFile(poisonPath, buildTestGeoIPDat(map[string][]netip.Prefix{"CN": poisoned}), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{GeoIPPath: poisonPath}, nil)
	if err == nil || res.Guardrails.Passed || !strings.Contains(err.Error(), "suspiciously broad") {
		t.Fatalf("expected poisoned /1 supernet to be blocked: res=%+v err=%v", res, err)
	}

	// 2. Guardrail: too few CN prefixes (< 1000) rejected
	tinyPath := filepath.Join(dir, "tiny.dat")
	if err := os.WriteFile(tinyPath, buildTestGeoIPDat(map[string][]netip.Prefix{"CN": makeSyntheticCNPrefixes(0, 10)}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{GeoIPPath: tinyPath}, nil); err == nil || !strings.Contains(err.Error(), "< minimum 1000") {
		t.Fatalf("expected tiny CN dataset to be rejected, got: %v", err)
	}

	// 3. Establish baseline v1 (1200 entries), then test high churn (>35%) guardrail + --force override
	v1Path := filepath.Join(dir, "v1.dat")
	if err := os.WriteFile(v1Path, buildTestGeoIPDat(map[string][]netip.Prefix{"CN": makeSyntheticCNPrefixes(0, 1200)}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{GeoIPPath: v1Path, Apply: true}, nil); err != nil {
		t.Fatalf("baseline apply failed: %v", err)
	}

	// Shift by 500 entries -> 1000/1200 = 83.3% churn (> 35%)
	v2HighChurnPath := filepath.Join(dir, "v2-churn.dat")
	if err := os.WriteFile(v2HighChurnPath, buildTestGeoIPDat(map[string][]netip.Prefix{"CN": makeSyntheticCNPrefixes(500, 1200)}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{GeoIPPath: v2HighChurnPath, Apply: true}, nil); err == nil || !strings.Contains(err.Error(), "churn") {
		t.Fatalf("expected high churn to be blocked without --force, got: %v", err)
	}

	// With --force, guardrail passes with warning; inject reload failure to verify full rollback of both files!
	polBefore, _ := os.ReadFile(polPath)
	stateBefore, _ := os.ReadFile(GeoIPStatePath(polPath))
	_, err = RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		GeoIPPath: v2HighChurnPath,
		Force:     true,
		Apply:     true,
	}, func(string) (ReloadResult, error) {
		return ReloadResult{}, fmt.Errorf("simulated reload failure")
	})
	if err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("expected reload rollback error, got: %v", err)
	}
	polAfter, _ := os.ReadFile(polPath)
	stateAfter, _ := os.ReadFile(GeoIPStatePath(polPath))
	if string(polAfter) != string(polBefore) || string(stateAfter) != string(stateBefore) {
		t.Fatalf("policy.json or geoip-state.json was not restored after reload failure")
	}
}

func TestGeoIPRefreshRemoteHTTPSAndSHA256Verification(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["10.208.0.0/24"]}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	dat := buildTestGeoIPDat(map[string][]netip.Prefix{"CN": makeSyntheticCNPrefixes(0, 1100)})
	sum := sha256.Sum256(dat)
	goodHex := hex.EncodeToString(sum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(dat)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", goodHex)
		case "/bad.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", strings.Repeat("0", 64))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Plain HTTP rejected
	if _, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		URL: "http://example.com/geoip.dat", SHA256: goodHex,
	}, nil); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected plain HTTP URL to be rejected, got: %v", err)
	}

	// Raw URL without SHA-256 rejected
	if _, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		URL: srv.URL + "/geoip.dat", HTTPClient: srv.Client(),
	}, nil); err == nil || !strings.Contains(err.Error(), "SHA-256 verification") {
		t.Fatalf("expected remote URL without SHA-256 to be rejected, got: %v", err)
	}

	// Mismatched SHA-256 rejected
	if _, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		URL: srv.URL + "/geoip.dat", SHA256URL: srv.URL + "/bad.sha256sum", HTTPClient: srv.Client(),
	}, nil); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected mismatched SHA-256 to be rejected, got: %v", err)
	}

	// Valid HTTPS + paired .sha256sum + --save-geoip succeeds
	savedPath := filepath.Join(dir, "cached-geoip.dat")
	res, err := RefreshPolicyFileGeoIP(context.Background(), polPath, nil, GeoIPRefreshRequest{
		URL:        srv.URL + "/geoip.dat",
		SHA256URL:  srv.URL + "/geoip.dat.sha256sum",
		SaveGeoIP:  savedPath,
		Apply:      true,
		HTTPClient: srv.Client(),
	}, nil)
	if err != nil || !res.Applied || !res.SHA256Verified || res.GeoIPSHA256 != goodHex || res.SavedGeoIPPath != savedPath {
		t.Fatalf("expected verified HTTPS refresh to succeed: res=%+v err=%v", res, err)
	}
	savedBytes, err := os.ReadFile(savedPath)
	if err != nil || len(savedBytes) != len(dat) {
		t.Fatalf("saved geoip.dat mismatch: err=%v len=%d want=%d", err, len(savedBytes), len(dat))
	}
}

func TestSymmetricChurnPercentAndDiffPrefixFormatting(t *testing.T) {
	if raw, rounded := SymmetricChurnPercent(0, 0, 0); raw != 0 || rounded != 0 {
		t.Fatalf("empty->empty churn = (%v, %v), want (0, 0)", raw, rounded)
	}
	if raw, rounded := SymmetricChurnPercent(0, 1, 0); raw != 100.0 || rounded != 100.0 {
		t.Fatalf("empty->nonempty churn = (%v, %v), want (100, 100)", raw, rounded)
	}
	// Tiny non-zero churn (<0.05%) rounds to 0.0 for display but keeps raw > 0 for threshold checks.
	if raw, rounded := SymmetricChurnPercent(3000, 1, 0); raw <= 0 || rounded != 0 {
		t.Fatalf("tiny churn = (%v, %v), want raw>0 and rounded==0", raw, rounded)
	}
	if raw, rounded := SymmetricChurnPercent(4, 1, 1); raw != 50.0 || rounded != 50.0 {
		t.Fatalf("50%% churn = (%v, %v), want (50, 50)", raw, rounded)
	}

	// diffPrefixes must match canonical prefixString formatting (including IPv4-mapped IPv6).
	mapped := netip.MustParsePrefix("::ffff:192.0.2.1/128")
	added, removed := diffPrefixes(nil, []netip.Prefix{mapped})
	want := Strings([]netip.Prefix{mapped})
	if len(added) != 1 || len(removed) != 0 || added[0] != want[0] {
		t.Fatalf("diffPrefixes formatting drifted from Strings(): got added=%v want=%v", added, want)
	}
}

type cnTransport func(*http.Request) (*http.Response, error)

func (f cnTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDownloadGeoIPCN(t *testing.T) {
	base := makeSyntheticCNPrefixes(0, 1100)
	for _, tc := range []struct {
		name     string
		cn       []netip.Prefix
		previous []string
		wantErr  string
	}{
		{"first import", base, nil, ""},
		{"replace stale", base, Strings(makeSyntheticCNPrefixes(1, 1100)), ""},
		{"corruption", base, nil, "SHA-256 mismatch"},
		{"truncated", base[:500], nil, "minimum"},
		{"too broad", append(slices.Clone(base), netip.MustParsePrefix("4.0.0.0/6")), nil, "broad"},
		{"churn", base, Strings(makeSyntheticCNPrefixes(1200, 1100)), "churn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dat := buildTestGeoIPDat(map[string][]netip.Prefix{
				"CN": append(slices.Clone(tc.cn), netip.MustParsePrefix("2001:db8::/32")),
				"US": {netip.MustParsePrefix("192.0.2.0/24")},
			})
			h := &http.Client{Transport: cnTransport(func(r *http.Request) (*http.Response, error) {
				const url = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
				body := string(dat)
				switch r.URL.String() {
				case url + ".sha256sum":
					body = fmt.Sprintf("%x  geoip.dat", sha256.Sum256(dat))
				case url:
					if tc.name == "corruption" {
						body += "x"
					}
				default:
					t.Fatalf("unexpected URL %v", r.URL)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			got, err := DownloadGeoIPCN(t.Context(), tc.previous, h)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || got != nil {
					t.Fatalf("expected %q, got %d entries and %v", tc.wantErr, len(got), err)
				}
			} else if err != nil || !slices.Equal(got, Strings(base)) {
				t.Fatalf("CN import: %d entries, %v", len(got), err)
			}
		})
	}
}
