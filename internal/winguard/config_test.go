package winguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadConfigExcludedInterface(t *testing.T) {
	dir := t.TempDir()
	write := func(data string) error {
		return os.WriteFile(filepath.Join(dir, "windows.json"), []byte(data), 0600)
	}

	if err := write(`{"direct_cidrs":["192.0.2.42/32"],"excluded_interface":{"index":37,"luid":123456789}}`); err != nil {
		t.Fatal(err)
	}
	cfg, err := ReadConfig(filepath.Join(dir, "windows.json"))
	if err != nil || cfg.ExcludedInterface == nil || cfg.ExcludedInterface.Index != 37 || cfg.ExcludedInterface.LUID != 123456789 {
		t.Fatalf("excluded interface: %+v, %v", cfg, err)
	}

	for _, data := range []string{
		`{"direct_cidrs":["192.0.2.42/32"],"excluded_interface":{"index":0,"luid":123456789}}`,
		`{"direct_cidrs":["192.0.2.42/32"],"excluded_interface":{"index":37,"luid":0}}`,
		`{"direct_cidrs":["192.0.2.42/32"],"excluded_interface":{"index":0,"luid":0}}`,
	} {
		if err := write(data); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadConfig(filepath.Join(dir, "windows.json")); err == nil || !strings.Contains(err.Error(), "excluded_interface") {
			t.Fatalf("accepted invalid excluded interface %s, err=%v", data, err)
		}
	}
}

func TestReadConfigKeepsInterfaceOptional(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "windows.json")
	if err := os.WriteFile(path, []byte(`{"direct_cidrs":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ReadConfig(path)
	if err != nil || cfg.ExcludedInterface != nil {
		t.Fatalf("legacy config: %+v, %v", cfg, err)
	}
}
