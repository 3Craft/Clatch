package winhost

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverClashVergeOnWindows(t *testing.T) {
	roaming := t.TempDir()
	vergeDir := filepath.Join(roaming, "io.github.clash-verge-rev.clash-verge-rev")
	if err := os.MkdirAll(vergeDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(vergeDir, "clash-verge.yaml")
	body := "proxies:\n- name: SG-01\n  type: vless\n  server: 1.1.1.1\n- name: US-01\n  type: trojan\n  server: us.example.org\n"
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	h := &Host{roamingConfigDir: func() (string, error) { return roaming, nil }}
	got := h.DiscoverLocalNodes(t.Context())
	if got.Source != "Clash Verge" || got.Config != "clash-verge.yaml" || len(got.Nodes) != 2 {
		t.Fatalf("unexpected report: %+v", got)
	}
}
