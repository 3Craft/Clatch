package proxy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestCommandValuesAndInspectCoreConfig(t *testing.T) {
	vals, err := commandValues([]string{"-f", "/etc/mihomo/config.yaml", "-d=/var/lib/mihomo"}, "-f", "-d")
	if err != nil || vals["-f"] != "/etc/mihomo/config.yaml" || vals["-d"] != "/var/lib/mihomo" {
		t.Fatalf("unexpected commandValues: %v (err=%v)", vals, err)
	}
	if _, err := commandValues([]string{"-f", "/a", "-f", "/b"}, "-f"); err == nil {
		t.Fatal("expected duplicate flag rejection")
	}
	if _, err := commandValues([]string{"--unknown", "1"}, "-f"); err == nil {
		t.Fatal("expected unknown flag rejection")
	}

	dir := t.TempDir()
	validXray := filepath.Join(dir, "xray.json")
	rawValid := `{
		"inbounds": [{
			"protocol": "dokodemo-door",
			"listen": "127.0.0.1",
			"port": 12345,
			"settings": {"followRedirect": true, "network": "tcp,udp"},
			"streamSettings": {"sockopt": {"tproxy": "tproxy"}}
		}],
		"outbounds": [
			{"protocol": "freedom", "streamSettings": {"sockopt": {"mark": 128}}},
			{"protocol": "blackhole"}
		]
	}`
	if err := os.WriteFile(validXray, []byte(rawValid), 0600); err != nil {
		t.Fatal(err)
	}
	port, err := inspectCoreConfig(&policy.Proxy{Kind: "xray-core", Config: validXray})
	if err != nil || port != 12345 {
		t.Fatalf("inspectCoreConfig valid xray failed: port=%d err=%v", port, err)
	}

	missingMark := filepath.Join(dir, "xray-nomark.json")
	rawNoMark := `{
		"inbounds": [{
			"protocol": "dokodemo-door",
			"port": 12345,
			"settings": {"followRedirect": true, "network": "tcp,udp"},
			"streamSettings": {"sockopt": {"tproxy": "tproxy"}}
		}],
		"outbounds": [{"protocol": "freedom"}]
	}`
	if err := os.WriteFile(missingMark, []byte(rawNoMark), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectCoreConfig(&policy.Proxy{Kind: "xray-core", Config: missingMark}); err == nil {
		t.Fatal("expected Xray without sockopt.mark=128 to fail")
	}
	if _, err := inspectCoreConfig(&policy.Proxy{Kind: "v2ray-core", Config: missingMark}); err == nil {
		t.Fatal("expected v2ray-core without sockopt.mark=128 to fail")
	}
	if port, err := inspectCoreConfig(&policy.Proxy{Kind: "v2ray-core", Config: validXray}); err != nil || port != 12345 {
		t.Fatalf("inspectCoreConfig valid v2ray-core failed: port=%d err=%v", port, err)
	}
}

func TestReadMihomoValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mihomo.yaml")
	validYAML := `
mode: rule
ipv6: false
routing-mark: 128
tproxy-port: 12345
dns:
  enable: true
  enhanced-mode: redir-host
  listen: 127.0.0.1:5353
`
	if err := os.WriteFile(cfgPath, []byte(validYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := policy.Config{
		Proxy: &policy.Proxy{
			Kind:       "mihomo",
			Mode:       "tproxy",
			Config:     cfgPath,
			DNSAddress: "127.0.0.1",
			DNSPort:    5353,
		},
	}
	info, err := ReadMihomo(cfg)
	if err != nil || info.TPROXYPort != 12345 {
		t.Fatalf("ReadMihomo valid tproxy failed: info=%+v err=%v", info, err)
	}

	badMarkPath := filepath.Join(dir, "mihomo-bad.yaml")
	if err := os.WriteFile(badMarkPath, []byte("routing-mark: 64\ntproxy-port: 12345\ndns:\n  enable: true\n  listen: 127.0.0.1:5353\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Proxy.Config = badMarkPath
	if _, err := ReadMihomo(cfg); err == nil {
		t.Fatal("expected ReadMihomo with routing-mark!=128 to fail")
	}
}

func TestAdapterRegistryAndGenericContract(t *testing.T) {
	kinds := SupportedKinds()
	for _, want := range []string{"generic", "mihomo", "sing-box", "v2ray-core", "xray-core"} {
		if !slices.Contains(kinds, want) {
			t.Fatalf("expected backend %q in SupportedKinds(), got %v", want, kinds)
		}
	}

	c, err := InspectContract(policy.Config{
		Proxy: &policy.Proxy{Kind: "generic", Mode: "tproxy", TPROXYPort: 12345},
	})
	if err != nil || c.TPROXYPort != 12345 || c.BypassMark != BypassMark || c.Mode != "tproxy" {
		t.Fatalf("generic TPROXY contract failed: %+v err=%v", c, err)
	}

	if _, err := InspectContract(policy.Config{
		Proxy: &policy.Proxy{Kind: "generic", Mode: "tproxy", TPROXYPort: 0},
	}); err == nil {
		t.Fatal("expected generic TPROXY without port to fail")
	}

	c, err = InspectContract(policy.Config{
		Proxy: &policy.Proxy{Kind: "generic", Mode: "tun"},
	})
	if err != nil || c.TUNDevice != ManagedTUNDevice || c.TPROXYPort != 0 || c.BypassMark != BypassMark {
		t.Fatalf("generic TUN contract failed: %+v err=%v", c, err)
	}

	if _, err := InspectContract(policy.Config{
		Proxy: &policy.Proxy{Kind: "generic", Mode: "tun", TPROXYPort: 12345},
	}); err == nil {
		t.Fatal("expected generic TUN with tproxy_port to fail")
	}

	gen, err := Lookup("generic")
	if err != nil {
		t.Fatal(err)
	}
	if err := gen.ValidateServiceArgs(policy.Config{}, nil); err != nil {
		t.Fatalf("expected generic adapter to allow argless ExecStart: %v", err)
	}
	if spec, err := gen.BinaryCheck(policy.Config{}, nil); err != nil || !spec.Skip {
		t.Fatalf("expected generic BinaryCheck.Skip=true, got %+v err=%v", spec, err)
	}
	if _, err := gen.ExtractNodes("/etc/proxy/config.json"); err == nil {
		t.Fatal("expected generic ExtractNodes to return guidance error")
	}
}

func TestSingBoxContractValidation(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid TPROXY with route.default_mark=128
	tproxyPath := filepath.Join(dir, "singbox-tproxy.json")
	if err := os.WriteFile(tproxyPath, []byte(`{
		"inbounds": [{"type": "tproxy", "listen": "127.0.0.1", "listen_port": 12345}],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "vless", "tag": "proxy", "server": "203.0.113.20", "server_port": 443}
		],
		"route": {"default_mark": 128}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := policy.Config{Proxy: &policy.Proxy{Kind: "sing-box", Mode: "tproxy", Config: tproxyPath}}
	c, err := InspectContract(cfg)
	if err != nil || c.TPROXYPort != 12345 || c.BypassMark != 128 {
		t.Fatalf("valid sing-box TPROXY failed: %+v err=%v", c, err)
	}

	// Mismatched explicit tproxy_port rejected
	cfg.Proxy.TPROXYPort = 12346
	if _, err := InspectContract(cfg); err == nil {
		t.Fatal("expected mismatched tproxy_port to fail")
	}
	cfg.Proxy.TPROXYPort = 12345
	if _, err := InspectContract(cfg); err != nil {
		t.Fatalf("expected matching tproxy_port to pass: %v", err)
	}

	// 2. Valid TPROXY with per-outbound routing_mark=128
	perMarkPath := filepath.Join(dir, "singbox-permark.json")
	if err := os.WriteFile(perMarkPath, []byte(`{
		"inbounds": [
			{"type": "tproxy", "listen": "0.0.0.0", "listen_port": 7893, "network": "tcp"},
			{"type": "tproxy", "listen": "0.0.0.0", "listen_port": 7893, "network": "udp"}
		],
		"outbounds": [
			{"type": "direct", "routing_mark": 128},
			{"type": "block"},
			{"type": "selector"}
		]
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err = InspectContract(policy.Config{Proxy: &policy.Proxy{Kind: "sing-box", Mode: "tproxy", Config: perMarkPath}})
	if err != nil || c.TPROXYPort != 7893 {
		t.Fatalf("valid per-outbound mark sing-box failed: %+v err=%v", c, err)
	}

	// 3. Missing mark rejected
	noMarkPath := filepath.Join(dir, "singbox-nomark.json")
	if err := os.WriteFile(noMarkPath, []byte(`{
		"inbounds": [{"type": "tproxy", "listen_port": 12345}],
		"outbounds": [{"type": "direct"}]
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectContract(policy.Config{Proxy: &policy.Proxy{Kind: "sing-box", Mode: "tproxy", Config: noMarkPath}}); err == nil {
		t.Fatal("expected sing-box without mark=128 to fail")
	}

	// 4. Valid Managed-TUN
	tunPath := filepath.Join(dir, "singbox-tun.json")
	if err := os.WriteFile(tunPath, []byte(`{
		"inbounds": [{
			"type": "tun",
			"interface_name": "clatch-tun",
			"address": ["172.31.255.1/30"],
			"mtu": 1500,
			"stack": "system",
			"auto_route": false,
			"auto_redirect": false
		}],
		"outbounds": [{"type": "direct"}],
		"route": {"default_mark": 128}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err = InspectContract(policy.Config{Proxy: &policy.Proxy{Kind: "sing-box", Mode: "tun", Config: tunPath}})
	if err != nil || c.TUNDevice != "clatch-tun" || c.TPROXYPort != 0 {
		t.Fatalf("valid sing-box TUN failed: %+v err=%v", c, err)
	}

	// 5. Managed-TUN with auto_route=true or IPv6 rejected
	badTunPath := filepath.Join(dir, "singbox-badtun.json")
	if err := os.WriteFile(badTunPath, []byte(`{
		"inbounds": [{
			"type": "tun",
			"interface_name": "clatch-tun",
			"address": ["172.31.255.1/30"],
			"auto_route": true
		}],
		"outbounds": [{"type": "direct"}],
		"route": {"default_mark": 128}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectContract(policy.Config{Proxy: &policy.Proxy{Kind: "sing-box", Mode: "tun", Config: badTunPath}}); err == nil {
		t.Fatal("expected sing-box TUN with auto_route=true to fail")
	}

	v6TunPath := filepath.Join(dir, "singbox-v6tun.json")
	if err := os.WriteFile(v6TunPath, []byte(`{
		"inbounds": [{
			"type": "tun",
			"interface_name": "clatch-tun",
			"address": ["172.31.255.1/30", "fdfe:dcba:9876::1/126"],
			"auto_route": false
		}],
		"outbounds": [{"type": "direct"}],
		"route": {"default_mark": 128}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectContract(policy.Config{Proxy: &policy.Proxy{Kind: "sing-box", Mode: "tun", Config: v6TunPath}}); err == nil {
		t.Fatal("expected sing-box TUN with IPv6 address to fail")
	}

	// 6. Service args & binary check
	sb, _ := Lookup("sing-box")
	if err := sb.ValidateServiceArgs(policy.Config{Proxy: &policy.Proxy{Config: tunPath}}, []string{"run", "-c", tunPath, "-D", "/var/lib/sing-box"}); err != nil {
		t.Fatalf("expected valid sing-box args, got %v", err)
	}
	if err := sb.ValidateServiceArgs(policy.Config{Proxy: &policy.Proxy{Config: tunPath}}, []string{"run", "-c", "/other.json"}); err == nil {
		t.Fatal("expected mismatched sing-box config arg to fail")
	}
	spec, err := sb.BinaryCheck(policy.Config{Proxy: &policy.Proxy{Config: tunPath}}, []string{"run", "-c", tunPath})
	if err != nil || spec.Skip || !spec.CheckVersion("sing-box version 1.11.0\n") || !slices.Equal(spec.TestArgs, []string{"check", "-c", tunPath}) {
		t.Fatalf("unexpected sing-box BinaryCheck: %+v err=%v", spec, err)
	}
}

func TestExtractNodesAcrossCores(t *testing.T) {
	dir := t.TempDir()

	// Xray JSON
	xrayPath := filepath.Join(dir, "xray.json")
	if err := os.WriteFile(xrayPath, []byte(`{
		"inbounds": [{"protocol": "dokodemo-door", "port": 12345}],
		"outbounds": [
			{"protocol": "freedom"},
			{"protocol": "blackhole"},
			{"protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10"}, {"address": "edge.example.com"}]}},
			{"protocol": "trojan", "settings": {"servers": [{"address": "198.51.100.5"}, {"address": "198.18.0.5"}]}},
			{"protocol": "wireguard", "settings": {"peers": [{"endpoint": "192.0.2.55:51820"}]}}
		]
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	ext, err := ExtractNodes("auto", xrayPath)
	if err != nil || ext.Kind != "xray-core" {
		t.Fatalf("auto ExtractNodes xray failed: %+v err=%v", ext, err)
	}
	wantIPs := []string{"192.0.2.55/32", "198.51.100.5/32", "203.0.113.10/32"}
	if !slices.Equal(ext.ProxyIPv4s, wantIPs) || !slices.Equal(ext.ProxyDomains, []string{"edge.example.com"}) {
		t.Fatalf("unexpected xray extracted nodes: %+v", ext)
	}

	// sing-box JSON
	sbPath := filepath.Join(dir, "singbox.json")
	if err := os.WriteFile(sbPath, []byte(`{
		"inbounds": [{"type": "tproxy", "listen_port": 12345}],
		"outbounds": [
			{"type": "direct"},
			{"type": "block"},
			{"type": "vless", "server": "203.0.113.44"},
			{"type": "hysteria2", "server": "hy2.example.net"},
			{"type": "wireguard", "peers": [{"server": "198.51.100.77"}]}
		]
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	ext, err = ExtractNodes("auto", sbPath)
	if err != nil || ext.Kind != "sing-box" {
		t.Fatalf("auto ExtractNodes sing-box failed: %+v err=%v", ext, err)
	}
	wantSB := []string{"198.51.100.77/32", "203.0.113.44/32"}
	if !slices.Equal(ext.ProxyIPv4s, wantSB) || !slices.Equal(ext.ProxyDomains, []string{"hy2.example.net"}) {
		t.Fatalf("unexpected sing-box extracted nodes: %+v", ext)
	}

	// Mihomo YAML
	mihomoPath := filepath.Join(dir, "mihomo.yaml")
	if err := os.WriteFile(mihomoPath, []byte("proxies:\n  - name: n1\n    type: ss\n    server: 203.0.113.88\n    port: 443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ext, err = ExtractNodes("auto", mihomoPath)
	if err != nil || ext.Kind != "mihomo" || !slices.Equal(ext.ProxyIPv4s, []string{"203.0.113.88/32"}) {
		t.Fatalf("auto ExtractNodes mihomo failed: %+v err=%v", ext, err)
	}
}
