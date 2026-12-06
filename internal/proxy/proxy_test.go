package proxy

import (
	"os"
	"path/filepath"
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
