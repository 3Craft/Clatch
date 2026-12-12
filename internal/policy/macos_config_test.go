package policy

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

func TestMacOSConfigValidationAndWhitelist(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	cfgPath := filepath.Join(dir, "macos.json")

	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.10/32","203.0.113.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	rawCfg := `{"schema":1,"platform":"macos","policy":` + strconv.Quote(polPath) + `}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := ReadMacOSConfig(cfgPath)
	if err != nil {
		t.Fatalf("ReadMacOSConfig: %v", err)
	}
	if cfg.Anchor != "com.clatch.guard" {
		t.Fatalf("schema 1 without anchor must retain the original guard, got %q", cfg.Anchor)
	}
	if !cfg.AllowLANEnabled() || !cfg.BlockLANDNSEnabled() || !cfg.AllowDHCPEnabled() || !cfg.LogDeniedEnabled() {
		t.Fatalf("unexpected macOS defaults")
	}
	if len(cfg.TUNMatchPrefixes()) != 1 || cfg.TUNMatchPrefixes()[0].String() != "198.18.0.0/15" {
		t.Fatalf("unexpected default tun match prefixes: %v", cfg.TUNMatchPrefixes())
	}
	if len(cfg.DNSUpstreams) != 0 {
		t.Fatalf("unexpected default DNS upstreams: %v", cfg.DNSUpstreams)
	}

	// Reject public_ipv6=true
	badCfg := cfg
	badCfg.PublicIPv6 = true
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected public_ipv6=true to be rejected")
	}

	// Whitelist add preview and apply (with fake reload)
	reloaded := false
	res, err := ManageMacOSDirectWhitelist(DirectWhitelistRequest{
		ConfigPath: cfgPath,
		Action:     "add",
		Inputs:     []string{"198.51.100.20", "203.0.113.42"},
		Apply:      true,
	}, func(path string) (ReloadResult, error) {
		reloaded = true
		return ReloadResult{Config: path, Policy: polPath, DirectNetworks: 3, PFApplied: true, Anchor: cfg.Anchor}, nil
	})
	if err != nil {
		t.Fatalf("ManageMacOSDirectWhitelist: %v", err)
	}
	if !res.Applied || !reloaded {
		t.Fatalf("expected apply+reload, got applied=%t reloaded=%t", res.Applied, reloaded)
	}
	if !slices.Equal(res.Added, []string{"198.51.100.20/32"}) {
		t.Fatalf("unexpected added entries: %v", res.Added)
	}
	if len(res.AlreadyCovered) != 1 {
		t.Fatalf("expected 203.0.113.42 to be covered by 203.0.113.0/24, got %v", res.AlreadyCovered)
	}
}

func TestReadMacOSDNSUpstreams(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{"schema":1,"networks":["203.0.113.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	for _, tc := range []struct {
		name  string
		entry string
		valid bool
	}{
		{"DoT", `{"address":"192.0.2.53","protocol":"tcp","port":853}`, true},
		{"IPv6", `{"address":"2001:db8::53","protocol":"tcp","port":853}`, false},
		{"prefix", `{"address":"192.0.2.0/24","protocol":"udp","port":53}`, false},
		{"multicast", `{"address":"224.0.0.1","protocol":"udp","port":53}`, false},
		{"protocol", `{"address":"192.0.2.53","protocol":"any","port":53}`, false},
		{"port zero", `{"address":"192.0.2.53","protocol":"tcp","port":0}`, false},
		{"port overflow", `{"address":"192.0.2.53","protocol":"tcp","port":65536}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"schema":1,"platform":"macos","policy":` + strconv.Quote(policyPath) + `,"dns_upstreams":[` + tc.entry + `]}`
			if err := os.WriteFile(configPath, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := ReadMacOSConfig(configPath)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t, ReadMacOSConfig error=%v", tc.valid, err)
			}
			if tc.valid {
				want := MacOSDNSUpstream{Address: netip.MustParseAddr("192.0.2.53"), Protocol: "tcp", Port: 853}
				if !slices.Equal(cfg.DNSUpstreams, []MacOSDNSUpstream{want}) {
					t.Fatalf("DNS upstreams = %v, want [%v]", cfg.DNSUpstreams, want)
				}
			}
		})
	}
}

func TestExtractMihomoNodes(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "clash-verge.yaml")
	sample := `
dns:
  enable: true
  fake-ip-range: 198.18.0.1/16
tun:
  enable: true
  inet4-address:
    - 198.18.0.1/30
proxies:
  - name: jp-1
    type: ss
    server: 198.51.100.10
    port: 443
    password: secret-should-never-appear
  - name: hk-1
    type: trojan
    server: hk.example.com
    port: 443
    password: another-secret
  - name: jp-dup
    type: vmess
    server: 198.51.100.10
    port: 8443
`
	if err := os.WriteFile(yamlPath, []byte(sample), 0600); err != nil {
		t.Fatal(err)
	}
	extracted, err := ExtractMihomoNodes(yamlPath)
	if err != nil {
		t.Fatalf("ExtractMihomoNodes: %v", err)
	}
	if extracted.ProxyCount != 3 {
		t.Fatalf("expected 3 proxies, got %d", extracted.ProxyCount)
	}
	if !slices.Equal(extracted.ProxyIPv4s, []string{"198.51.100.10/32"}) {
		t.Fatalf("unexpected proxy IPv4s: %v", extracted.ProxyIPv4s)
	}
	if !slices.Equal(extracted.ProxyDomains, []string{"hk.example.com"}) {
		t.Fatalf("unexpected proxy domains: %v", extracted.ProxyDomains)
	}
	if !slices.Contains(extracted.TUNMatchCIDRs, "198.18.0.0/16") || !slices.Contains(extracted.TUNMatchCIDRs, "198.18.0.0/30") {
		t.Fatalf("unexpected TUN match CIDRs: %v", extracted.TUNMatchCIDRs)
	}
}

func TestExtractMihomoProxyProviders(t *testing.T) {
	dir := t.TempDir()
	provPath := filepath.Join(dir, "sub.yaml")
	mainPath := filepath.Join(dir, "clash-verge.yaml")

	provYAML := `
proxies:
  - name: prov-1
    type: vless
    server: 203.0.113.55
    port: 443
  - name: prov-2
    type: trojan
    server: edge.provider.example
    port: 443
`
	mainYAML := `
dns:
  default-nameserver:
    - 223.5.5.5
proxy-providers:
  main-sub:
    type: http
    path: ./sub.yaml
proxies:
  - name: direct-node
    type: ss
    server: 198.51.100.77
    port: 443
`
	if err := os.WriteFile(provPath, []byte(provYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainPath, []byte(mainYAML), 0600); err != nil {
		t.Fatal(err)
	}

	extracted, err := ExtractMihomoNodes(mainPath)
	if err != nil {
		t.Fatalf("ExtractMihomoNodes: %v", err)
	}
	if extracted.ProxyCount != 3 {
		t.Fatalf("expected 3 total proxies across main + provider, got %d", extracted.ProxyCount)
	}
	if !slices.Equal(extracted.ProxyIPv4s, []string{"198.51.100.77/32", "203.0.113.55/32"}) {
		t.Fatalf("unexpected provider IPv4s: %v", extracted.ProxyIPv4s)
	}
	if !slices.Equal(extracted.ProxyDomains, []string{"edge.provider.example"}) {
		t.Fatalf("unexpected provider domains: %v", extracted.ProxyDomains)
	}
	if !slices.Equal(extracted.Nameservers, []string{"223.5.5.5:53"}) {
		t.Fatalf("unexpected nameservers: %v", extracted.Nameservers)
	}
}

func TestDecodeGeoIPv4(t *testing.T) {
	encodeVarint := func(v uint64) []byte {
		var buf []byte
		for v >= 0x80 {
			buf = append(buf, byte(v)|0x80)
			v >>= 7
		}
		return append(buf, byte(v))
	}
	encodeBytes := func(fieldNum uint64, payload []byte) []byte {
		out := encodeVarint((fieldNum << 3) | 2)
		out = append(out, encodeVarint(uint64(len(payload)))...)
		return append(out, payload...)
	}
	encodeCIDR := func(ip []byte, prefix uint64) []byte {
		var b []byte
		b = append(b, encodeBytes(1, ip)...)
		b = append(b, encodeVarint((2<<3)|0)...)
		b = append(b, encodeVarint(prefix)...)
		return b
	}
	encodeGroup := func(code string, cidrs ...[]byte) []byte {
		var g []byte
		g = append(g, encodeBytes(1, []byte(code))...)
		for _, c := range cidrs {
			g = append(g, encodeBytes(2, c)...)
		}
		return encodeBytes(1, g)
	}

	var raw []byte
	raw = append(raw, encodeGroup("CN",
		encodeCIDR([]byte{1, 1, 8, 0}, 24),
		encodeCIDR([]byte{198, 18, 0, 0}, 15),                                        // Fake-IP pool must be excluded
		encodeCIDR([]byte{0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 20), // IPv6 excluded
	)...)
	raw = append(raw, encodeGroup("US", encodeCIDR([]byte{8, 8, 8, 0}, 24))...)

	prefixes, err := DecodeGeoIPv4(raw, []string{"cn"})
	if err != nil {
		t.Fatalf("DecodeGeoIPv4: %v", err)
	}
	if !slices.Equal(Strings(prefixes), []string{"1.1.8.0/24"}) {
		t.Fatalf("expected only [1.1.8.0/24], got %v", Strings(prefixes))
	}

	if _, err := DecodeGeoIPv4(raw, []string{"ZZ"}); err == nil {
		t.Fatalf("expected error for missing GeoIP group ZZ")
	}
}

func TestSchemaOneAnchorCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"schema":1,"networks":["192.0.2.1/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for anchor, want := range map[string]string{
		"": "com.clatch.guard", "com.clatch.guard": "com.clatch.guard", "lab.custom": "lab.custom", DefaultMacOSAnchor: "work.ontology.clatch.guard",
	} {
		cfg := MacOSConfig{Schema: 1, Platform: "macos", Policy: path, Anchor: anchor}
		if err := cfg.Validate(); err != nil || cfg.Anchor != want {
			t.Errorf("anchor %q resolved as %q: %v", anchor, cfg.Anchor, err)
		}
	}
}
