//go:build windows && (amd64 || arm64)

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clatch-gateway/internal/winguard"
)

func TestDesktopPreviewUsesGuardPlan(t *testing.T) {
	text := " 192.0.2.8 \r\n\r\n 192.0.2.8/32\n198.51.100.0/24 "
	report, err := previewEntries(text)
	if err != nil || !slices.Equal(report.DirectCIDRs, []string{"127.0.0.0/8", "192.0.2.8/32", "198.51.100.0/24"}) || report.Active {
		t.Fatalf("preview: %+v, %v", report, err)
	}
	for _, invalid := range []string{"example.org", "::1", "192.0.2.8/24", "0.0.0.0/0", "0.0.0.0/1\n128.0.0.0/1"} {
		if _, err := previewEntries(invalid); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestDesktopConfigImportAndPersistence(t *testing.T) {
	dir := t.TempDir()
	adjacent := filepath.Join(dir, "portable app", "windows.json")
	saved := filepath.Join(dir, "user settings", "windows.json")
	check := func(wantText, wantPath string) {
		t.Helper()
		got, path, err := loadFrom(saved, adjacent)
		if err != nil || got != wantText || path != wantPath {
			t.Fatalf("load: text=%q path=%q err=%v", got, path, err)
		}
	}
	check("", saved)
	if err := saveConfig(adjacent, parseEntries("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.1/32", adjacent)
	if err := saveConfig(saved, parseEntries("198.51.100.14")); err != nil {
		t.Fatal(err)
	}
	check("198.51.100.14/32", saved)
	if err := saveConfig(saved, parseEntries("")); err != nil {
		t.Fatal(err)
	}
	if cfg, err := winguard.ReadConfig(saved); err != nil || cfg.DirectCIDRs == nil || len(cfg.DirectCIDRs) != 0 {
		t.Fatalf("empty list must round-trip: %+v, %v", cfg, err)
	}
	// Corruption must surface instead of silently falling back to the import.
	for _, data := range []string{`{}`, `{"direct_cidrs":["192.0.2.1/32"],"extra":0}`, `{"direct_cidrs":["0.0.0.0/0"]}`} {
		if err := os.WriteFile(saved, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, path, err := loadFrom(saved, adjacent); err == nil || path != saved {
			t.Fatalf("load invalid saved config: path=%q, err=%v", path, err)
		}
	}
	data, err := os.ReadFile(adjacent)
	if err != nil || !strings.Contains(string(data), "192.0.2.1/32") {
		t.Fatalf("import source changed: %q, %v", data, err)
	}
}
