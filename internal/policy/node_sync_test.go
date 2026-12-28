package policy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

func TestRecoveryNodeValidation(t *testing.T) {
	for _, v := range []string{"localhost", "abc.", "foo.local", "ab..net", "1.2.3.4", "abc.com;true", "a.-b.net", "-a.com", "A.com", "example.com\n", "*.example.com"} {
		if ValidNodeDomain(v) {
			t.Errorf("accepted %q", v)
		}
	}
	for _, s := range []string{"0.0.0.0", "10.1.0.1", "192.168.1.1", "127.0.0.1", "100.64.0.1", "169.254.1.1", "203.0.113.2", "198.18.0.5", "::1", "224.0.0.1"} {
		if PublicNodeIP(netip.MustParseAddr(s)) {
			t.Errorf("accepted %s", s)
		}
	}
	var records []netip.Addr
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip4" || host != "node.example.org." {
			t.Fatal("unexpected lookup")
		}
		return records, nil
	}
	records = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	if got := ResolveNode(t.Context(), "node.example.org", lookup); !slices.Equal(got, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatal(got)
	}
	records = append(records, netip.MustParseAddr("198.18.1.3"))
	if got := ResolveNode(t.Context(), "node.example.org", lookup); len(got) != 0 {
		t.Fatal("accepted mixed fake response")
	}
}

func TestRecoveryNodeOwnership(t *testing.T) {
	path, file := setupRoutedFixture(t, `["1.1.1.1/32","9.9.9.0/24"]`)
	if err := os.WriteFile(path, []byte(`{"schema":1,"platform":"macos","policy":`+strconv.Quote(file)+`}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	host := "node.example.org"
	var calls int
	reload := func(p string) (ReloadResult, error) {
		calls++
		_, err := ReadMacOSConfig(p)
		return ReloadResult{}, err
	}
	update := func(action string, ips ...string) {
		t.Helper()
		_, err := ChangeNodes(cfg, action, host, NodeBindings{host: ips}, true, reload)
		if err != nil {
			t.Fatal(err)
		}
	}
	verify := func(want ...string) {
		t.Helper()
		mc, err := ReadMacOSConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := Strings(mc.DirectPrefixes()); !slices.Equal(want, got) {
			t.Fatalf("expected %v, got %v", want, got)
		}
		src, err := ReadSource(file)
		if err != nil || src.Metadata["purpose"] != "test-policy" || len(src.Networks) != 2 {
			t.Fatal("static policy or metadata changed")
		}
	}
	update("follow", "1.1.1.1", "8.8.8.8")
	verify("1.1.1.1/32", "8.8.8.8/32", "9.9.9.0/24")
	update("sync", "8.8.4.4", "9.9.9.9")
	verify("1.1.1.1/32", "8.8.4.4/32", "9.9.9.0/24")
	update("sync", "8.8.4.4", "9.9.9.9")
	if calls != 2 {
		t.Fatal("unchanged nodes triggered reload")
	}
	failed := errors.New("mock reload failure")
	_, err = ChangeNodes(cfg, "sync", "", NodeBindings{host: {"8.8.8.8"}}, true, func(string) (ReloadResult, error) { return ReloadResult{}, failed })
	if !errors.Is(err, failed) {
		t.Fatal(err)
	}
	verify("1.1.1.1/32", "8.8.4.4/32", "9.9.9.0/24")
	update("sync")
	verify("1.1.1.1/32", "9.9.9.0/24")
	update("unfollow")
	update("sync", "8.8.8.8")
	verify("1.1.1.1/32", "9.9.9.0/24")
	if calls != 4 {
		t.Fatal("revoked node revived")
	}
	if _, err := ChangeNodes(cfg, "follow", host, NodeBindings{host: {"127.0.0.1"}}, true, reload); err == nil {
		t.Fatal("accepted loopback")
	}
}

func TestRecoveryLocalDiscovery(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(work, "config.yaml")
	for name, body := range map[string]string{
		main:                              "proxies:\n  - server: node.example.org\nproxy-providers:\n  local: {path: nodes.yml}\n  outside: {path: ../outside.yml}\n",
		filepath.Join(work, "nodes.yml"):  "proxies: [{server: 8.8.8.8}]\n",
		filepath.Join(dir, "outside.yml"): "proxies: [{server: 1.1.1.1}]\n",
	} {
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ExtractLocalNodes(main)
	if err != nil || !slices.Equal(got.ProxyDomains, []string{"node.example.org"}) || !slices.Equal(got.ProxyIPv4s, []string{"8.8.8.8/32"}) {
		t.Fatal(got, err)
	}
}

func TestExtractLocalNodesZeroIndentClashVerge(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "clash-verge.yaml")
	body := `mode: rule
proxies:
- name: JP-02
  type: vless
  server: jp.example.org
  port: 443
  uuid: secret-never-exposed
- name: JP-01
  type: trojan
  server: jp.example.org
  port: 443
  password: secret
- name: Direct-IP
  type: ss
  server: 1.1.1.1
  port: 8388
proxy-groups:
- name: PROXY
  type: select
  proxies:
  - JP-01
rules:
- DOMAIN,example.com,DIRECT
`
	if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ExtractLocalNodes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.ProxyDomains, []string{"jp.example.org"}) || !slices.Equal(got.ProxyIPv4s, []string{"1.1.1.1/32"}) {
		t.Fatalf("unexpected servers: %+v", got)
	}
	if !slices.Equal(got.ServerNames["jp.example.org"], []string{"JP-01", "JP-02"}) || !slices.Equal(got.ServerNames["1.1.1.1"], []string{"Direct-IP"}) {
		t.Fatalf("unexpected server names: %+v", got.ServerNames)
	}
	fallback := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(fallback, []byte("proxies:\n- name: Old\n  server: old.example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	name, nodes := DiscoverLocalProxyNodes([]string{filepath.Join(dir, "missing.yaml"), cfg, fallback})
	if name != "clash-verge.yaml" || len(nodes) != 2 || nodes[0].Host != "1.1.1.1" || !nodes[0].IsIP || nodes[1].Host != "jp.example.org" {
		t.Fatalf("unexpected discovered nodes: %q %+v", name, nodes)
	}
}
