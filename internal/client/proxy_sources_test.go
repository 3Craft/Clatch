package client

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverProxySources(t *testing.T) {
	base := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		file := filepath.Join(base, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const fl = "com.follow.clash"
	const generation = "0123456789abcdef0123456789abcdef"
	const body = "tun: {enable: true, device: FlClash}\ndns: {fake-ip-range: 28.0.0.0/8}\nproxies: [{name: Live, server: 8.8.8.8}, {name: Fake, server: 198.18.1.1}]"
	valid := fmt.Sprintf(`{"body":{"generation":"%s","sha256":"%x","len":%d},"recipe":{"source":{"path":"/private/source.yaml"}}}`, generation, sha256.Sum256([]byte(body)), len(body))
	const party = "proxies: [{name: Party, server: edge.example.org, password: private}]"
	const inactive = "proxies: [{name: inactive, server: old.example.org}]"
	write("mihomo-party/work/config.yaml", party)
	write("mihomo-party/profiles/obsolete.yaml", inactive)
	write("io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml", "proxies: [{name: Verge, server: 1.1.1.1}]")
	write(fl+"/profiles/other.yaml", inactive)
	write(fl+"/config.yaml", inactive)
	write(fl+"/accepted/"+generation+".body", body)
	write(fl+"/accepted.json", valid)
	if !FlClashTUNEnabled(filepath.Join(base, fl)) {
		t.Fatal("active FlClash profile missing")
	}
	got := DiscoverProxySources(t.Context(), base, fl, nil)
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "inactive") {
		t.Fatalf("unexpected data %s", raw)
	}
	if len(got.Sources) != 3 {
		t.Fatal(got)
	}
	for i, want := range []string{"1.1.1.1", "edge.example.org", "8.8.8.8"} {
		if s := got.Sources[i]; len(s.Nodes) != 1 || s.Nodes[0].Host != want {
			t.Fatal(s)
		}
	}
	write(fl+"/accepted/"+generation+".body", strings.Replace(body, "8.8.8.8", "7.7.7.7", 1))
	if FlClashTUNEnabled(filepath.Join(base, fl)) {
		t.Fatal("accepted modified body")
	}
	write(fl+"/accepted/"+generation+".body", body)
	for _, bad := range []string{"{", "{}", strings.Replace(valid, generation, "../other", 1), strings.Replace(valid, generation, strings.Repeat("a", 32), 1), strings.Repeat(" ", 1<<20) + valid} {
		write(fl+"/accepted.json", bad)
		if got := DiscoverProxySources(t.Context(), base, fl, nil); len(got.Sources) != 2 {
			t.Fatal(got)
		}
	}
}
