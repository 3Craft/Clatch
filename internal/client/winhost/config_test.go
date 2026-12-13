package winhost

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/winguard"
)

func TestWindowsPlanContract(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "testdata", "contracts", "windows")
	text, _, err := loadFrom(filepath.Join(dir, "guard.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if text.Text != "192.0.2.8/32\r\n198.51.100.0/24\r\n198.51.100.9/32" {
		t.Fatalf("loaded draft must retain redundant rows: %+v", text)
	}
	data, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Captured from clatch windows plan --config guard.json --json.
	var want winguard.Report
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	got, err := (&Host{}).PreviewEntries(text)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("desktop plan: %+v, %v; CLI plan: %+v", got, err, want)
	}
}

func TestDesktopPreviewUsesGuardPlan(t *testing.T) {
	text := " 192.0.2.8 \r\n\r\n 192.0.2.8/32\n198.51.100.0/24 "
	report, err := PreviewEntries(client.WindowsDraft{Text: text})
	if err != nil || !slices.Equal(report.DirectCIDRs, []string{"127.0.0.0/8", "192.0.2.8/32", "198.51.100.0/24"}) || report.Active {
		t.Fatalf("preview: %+v, %v", report, err)
	}
	for _, invalid := range []string{"example.org", "::1", "192.0.2.8/24", "0.0.0.0/0", "0.0.0.0/1\n128.0.0.0/1"} {
		if _, err := PreviewEntries(client.WindowsDraft{Text: invalid}); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestDesktopConfigImportAndPersistence(t *testing.T) {
	dir := t.TempDir()
	adjacent := filepath.Join(dir, "portable app", "windows.json")
	saved := filepath.Join(dir, "user settings", "windows.json")
	h := &Host{
		configPath: func() (string, error) { return saved, nil },
		executable: func() (string, error) { return filepath.Join(dir, "portable app", "Clatch.exe"), nil },
	}
	check := func(wantText, wantPath string) {
		t.Helper()
		got, path, err := h.LoadEntries()
		if err != nil || got.Text != wantText || len(got.GeoIPCN) != 0 || path != wantPath {
			t.Fatalf("load: text=%+v path=%q err=%v", got, path, err)
		}
	}
	if label, err := h.ConfigPath(); err != nil || label != settingsLabel {
		t.Fatalf("config label: %q, %v", label, err)
	}
	check("", settingsLabel)
	if err := saveConfig(adjacent, ParseEntries("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.1/32", adjacent)
	if err := h.SaveEntries(client.WindowsDraft{Text: "198.51.100.14"}); err != nil {
		t.Fatal(err)
	}
	if err := h.SaveEntries(client.WindowsDraft{Text: "198.51.100.14/24"}); err == nil {
		t.Fatal("invalid draft overwrote the previous saved entries")
	}
	check("198.51.100.14/32", settingsLabel)
	if err := h.SaveEntries(client.WindowsDraft{Text: ""}); err != nil {
		t.Fatal(err)
	}
	check("", settingsLabel)
	if cfg, err := winguard.ReadConfig(saved); err != nil || cfg.DirectCIDRs == nil || len(cfg.DirectCIDRs) != 0 {
		t.Fatalf("empty list must round-trip: %+v, %v", cfg, err)
	}
	// Corruption must surface instead of silently falling back to the import.
	for _, data := range []string{`{}`, `{"direct_cidrs":["192.0.2.1/32"],"extra":0}`, `{"direct_cidrs":["0.0.0.0/0"]}`} {
		if err := os.WriteFile(saved, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, path, err := h.LoadEntries(); err == nil || path != settingsLabel {
			t.Fatalf("load invalid saved config: path=%q, err=%v", path, err)
		}
	}
	data, err := os.ReadFile(adjacent)
	if err != nil || !strings.Contains(string(data), "192.0.2.1/32") {
		t.Fatalf("import source changed: %q, %v", data, err)
	}
}

func TestWindowsPreferences(t *testing.T) {
	for _, tc := range []struct {
		language, minutes string
		wantLanguage      string
		wantMinutes       int
	}{
		{"en", "45", "en", 45},
		{"zh", "invalid", "zh", 15},
		{"", "", "system", 15},
		{"unknown", "-5", "system", 15},
		{"system", "9999999999999", "system", 15},
	} {
		p := preferences(tc.language, tc.minutes, true)
		if p.Language != tc.wantLanguage || p.Minutes != tc.wantMinutes || !p.Chinese {
			t.Errorf("preferences(%q,%q,true) = %+v", tc.language, tc.minutes, p)
		}
	}
}

func TestManagedGroupRoundTrip(t *testing.T) {
	dir := t.TempDir()
	saved := filepath.Join(dir, "windows.json")
	h := &Host{
		configPath: func() (string, error) { return saved, nil },
		executable: func() (string, error) { return filepath.Join(dir, "test.exe"), nil },
	}
	// Include an explicit duplicate, a more-specific custom host and a CN-only row.
	d := client.WindowsDraft{Text: "192.0.2.0/24\r\n192.0.2.5/32", GeoIPCN: []string{"192.0.2.0/24", "203.0.113.0/24"}}
	if err := h.SaveEntries(d); err != nil {
		t.Fatal(err)
	}
	reloaded, _, err := h.LoadEntries()
	if err != nil || !reflect.DeepEqual(d, reloaded) {
		t.Fatal(reloaded, err)
	}
	report, err := h.PreviewEntries(reloaded)
	if err != nil || !slices.Equal(report.DirectCIDRs, []string{"127.0.0.0/8", "192.0.2.0/24", "203.0.113.0/24"}) {
		t.Fatal(report, err)
	}
	reloaded.GeoIPCN = nil
	if err := h.SaveEntries(reloaded); err != nil {
		t.Fatal(err)
	}
	reloaded, _, err = h.LoadEntries()
	if err != nil || reloaded.Text != d.Text || len(reloaded.GeoIPCN) != 0 {
		t.Fatal(reloaded, err)
	}
	b, err := os.ReadFile(saved)
	if err != nil || strings.Contains(string(b), "geoip_cn") {
		t.Fatal(string(b), err)
	}
}

func TestExcludedInterfaceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	saved := filepath.Join(dir, "windows.json")
	h := &Host{
		configPath: func() (string, error) { return saved, nil },
		executable: func() (string, error) { return filepath.Join(dir, "test.exe"), nil },
	}
	want := &winguard.InterfaceIdentity{Index: 37, LUID: 123456789}
	draft := client.WindowsDraft{Text: "192.0.2.42", ExcludedInterface: want}
	if err := h.SaveEntries(draft); err != nil {
		t.Fatal(err)
	}
	got, _, err := h.LoadEntries()
	if err != nil || got.ExcludedInterface == nil || *got.ExcludedInterface != *want {
		t.Fatalf("excluded interface round trip: %+v, %v", got, err)
	}
	cfg := draftConfig(got)
	if cfg.ExcludedInterface == nil || *cfg.ExcludedInterface != *want {
		t.Fatalf("draft config lost excluded interface: %+v", cfg)
	}
}
