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

	// ReadInstallProfile must validate native-mode geoip path and diagnostic constraints.
	dir := t.TempDir()
	badGeoIP := filepath.Join(dir, "bad-geoip.json")
	if err := os.WriteFile(badGeoIP, []byte(`{
		"schema": 1,
		"interface": "eth0.100",
		"address": "192.0.2.10/24",
		"gateway": "192.0.2.1",
		"lan": ["192.0.2.0/24"],
		"native_mode": "tun",
		"geoip": "relative/geoip.dat"
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInstallProfile(badGeoIP); err == nil {
		t.Fatal("expected relative geoip path in native profile to be rejected")
	}

	// Native TPROXY profile with lan_icmp_diagnostic must be rejected (requires native TUN).
	badDiag := filepath.Join(dir, "bad-diag.json")
	if err := os.WriteFile(badDiag, []byte(`{
		"schema": 1,
		"interface": "eth0.100",
		"address": "192.0.2.10/24",
		"gateway": "192.0.2.1",
		"lan": ["192.0.2.0/24"],
		"native_mode": "tproxy",
		"lan_icmp_diagnostic": {"source": "192.0.2.20/32", "destination": "198.51.100.7/32"}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInstallProfile(badDiag); err == nil {
		t.Fatal("expected lan_icmp_diagnostic on native tproxy profile to be rejected")
	}

	// Valid VLAN interface with native TUN and diagnostic should pass.
	validNative := filepath.Join(dir, "valid-native.json")
	if err := os.WriteFile(validNative, []byte(`{
		"schema": 1,
		"interface": "eth0.100",
		"address": "192.0.2.10/24",
		"gateway": "192.0.2.1",
		"lan": ["192.0.2.0/24"],
		"native_mode": "tun",
		"geoip": "/usr/local/share/xray/geoip.dat",
		"lan_icmp_diagnostic": {"source": "192.0.2.20/32", "destination": "198.51.100.7/32"}
	}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInstallProfile(validNative); err != nil {
		t.Fatalf("expected valid VLAN native TUN profile to pass, got: %v", err)
	}
}
