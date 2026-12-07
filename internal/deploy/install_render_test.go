package deploy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInstallRenderPureLogicAndProfileValidation(t *testing.T) {
	if err := parseDefaultRoute([]byte(`[{"gateway":"192.0.2.1","dev":"eth0"}]`), "eth0", "192.0.2.1"); err != nil {
		t.Fatalf("parseDefaultRoute valid failed: %v", err)
	}
	if err := parseDefaultRoute([]byte(`[{"gateway":"192.0.2.2","dev":"eth0"}]`), "eth0", "192.0.2.1"); err == nil {
		t.Fatal("parseDefaultRoute should reject mismatched gateway")
	}

	keys := sysctlKeysFor("eth0", true)
	if !slices.Contains(keys, "net.ipv4.conf.eth0.rp_filter") || !slices.Contains(keys, "net.ipv6.conf.default.forwarding") {
		t.Fatalf("unexpected sysctlKeysFor: %v", keys)
	}

	profile := InstallProfile{
		Interface: "eth0",
		Address:   "192.0.2.10/24",
		Gateway:   "192.0.2.1",
	}
	rawIfaces := "auto eth0\niface eth0 inet static\n    address 192.0.2.10\n    netmask 255.255.255.0\n    gateway 192.0.2.1\n"
	updated, err := gatedInterfaces(rawIfaces, profile, "/usr/local/sbin/clatch guard ensure /etc/clatch/config.json eth0", "/etc/network/interfaces")
	if err != nil || !strings.Contains(updated, "pre-up /usr/local/sbin/clatch guard ensure") {
		t.Fatalf("gatedInterfaces failed: err=%v\n%s", err, updated)
	}

	dir := t.TempDir()
	// Profile without proxy backend must be rejected.
	missingProxy := filepath.Join(dir, "missing-proxy.json")
	if err := os.WriteFile(missingProxy, []byte(`{
		"schema": 1,
		"interface": "eth0.100",
		"address": "192.0.2.10/24",
		"gateway": "192.0.2.1",
		"lan": ["192.0.2.0/24"]
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInstallProfile(missingProxy); err == nil {
		t.Fatal("expected install profile without proxy backend to be rejected")
	}

	// TPROXY profile with lan_icmp_diagnostic must be rejected (requires TUN mode).
	badDiag := filepath.Join(dir, "bad-diag.json")
	if err := os.WriteFile(badDiag, []byte(`{
		"schema": 1,
		"interface": "eth0.100",
		"address": "192.0.2.10/24",
		"gateway": "192.0.2.1",
		"lan": ["192.0.2.0/24"],
		"proxy": {
			"kind": "sing-box",
			"mode": "tproxy",
			"service": "sing-box.service",
			"binary": "/usr/local/bin/sing-box",
			"config": "/etc/sing-box/config.json",
			"policy_source": "/root/gateway-policy.json",
			"dns_address": "127.0.0.1",
			"dns_port": 53
		},
		"lan_icmp_diagnostic": {"source": "192.0.2.20/32", "destination": "198.51.100.7/32"}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInstallProfile(badDiag); err == nil {
		t.Fatal("expected lan_icmp_diagnostic on TPROXY profile to be rejected")
	}

	// Valid VLAN interface with Managed-TUN and diagnostic should pass.
	validTUN := filepath.Join(dir, "valid-tun.json")
	if err := os.WriteFile(validTUN, []byte(`{
		"schema": 1,
		"interface": "eth0.100",
		"address": "192.0.2.10/24",
		"gateway": "192.0.2.1",
		"lan": ["192.0.2.0/24"],
		"proxy": {
			"kind": "sing-box",
			"mode": "tun",
			"service": "sing-box.service",
			"binary": "/usr/local/bin/sing-box",
			"config": "/etc/sing-box/config.json",
			"policy_source": "/root/gateway-policy.json",
			"dns_address": "127.0.0.1",
			"dns_port": 53
		},
		"lan_icmp_diagnostic": {"source": "192.0.2.20/32", "destination": "198.51.100.7/32"}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInstallProfile(validTUN); err != nil {
		t.Fatalf("expected valid VLAN Managed-TUN profile to pass, got: %v", err)
	}
}
