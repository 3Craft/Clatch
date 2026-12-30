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
	sources := h.DiscoverLocalNodes(t.Context()).Sources
	if len(sources) != 1 {
		t.Fatal(sources)
	}
	got := sources[0]
	if got.Source != "Clash Verge" || got.Config != "clash-verge.yaml" || len(got.Nodes) != 2 {
		t.Fatalf("unexpected report: %+v", got)
	}
}

func TestDiscoverPartyAndFlClashOnWindows(t *testing.T) {
	base := t.TempDir()
	for _, path := range []string{"mihomo-party/work/config.yml", "com.follow/clash/config.yaml"} {
		file := filepath.Join(base, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("proxies: [{server: 1.1.1.1}]"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &Host{roamingConfigDir: func() (string, error) { return base, nil }}
	sources := h.DiscoverLocalNodes(t.Context()).Sources
	if len(sources) != 2 || sources[0].Source != "Mihomo Party" || sources[1].Source != "FlClash" {
		t.Fatal(sources)
	}
	for _, s := range sources {
		if len(s.Nodes) != 1 || s.Nodes[0].Host != "1.1.1.1" {
			t.Fatal(s)
		}
	}
}
