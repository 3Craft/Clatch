package firewall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"clatch-gateway/internal/policy"
)

func TestRenderRoutedGuardUnmanagedEgressDevice(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(`{"schema":1,"networks":["192.0.2.1/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	config := policy.RoutedConfig{
		Schema:     1,
		LANDevices: []string{"br-lan"},
		LAN:        []string{"192.168.100.0/24"},
		Uplinks:    []policy.Uplink{{Network: "wan", Device: "eth0"}},
		Policy:     policyPath,
	}
	for _, device := range []string{"eth2", "eth0", "br-lan"} {
		config.UnmanagedEgressDevices = []string{device}
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := policy.ReadRoutedConfig(path)
		if device != "eth2" {
			if err == nil {
				t.Fatalf("accepted unmanaged egress on protected interface %s", device)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		rules, err := RenderRoutedGuard(loaded)
		if err != nil {
			t.Fatalf("RenderRoutedGuard failed: %v", err)
		}
		if !strings.Contains(rules, `set local_devices { type ifname; elements = { "lo", "br-lan", "eth2" }; }`) ||
			!strings.Contains(rules, `set lan { type ifname; elements = { "br-lan" }; }`) {
			t.Fatalf("unmanaged egress changed the protected LAN ingress set:\n%s", rules)
		}
	}
	if _, err := RenderRoutedGuard(policy.RoutedConfig{}); err == nil {
		t.Fatal("expected RenderRoutedGuard to reject empty config")
	}
}

func TestRenderRoutedQuarantine(t *testing.T) {
	rules, err := RenderRoutedQuarantine([]string{"eth2", "eth2"})
	if err != nil {
		t.Fatalf("RenderRoutedQuarantine failed: %v", err)
	}
	if !strings.Contains(rules, "table inet "+RoutedQuarantineTableName) ||
		!strings.Contains(rules, `set quarantined { type ifname; elements = { "eth2" }; }`) ||
		!strings.Contains(rules, "hook forward priority -20") ||
		!strings.Contains(rules, "hook postrouting priority 100") {
		t.Fatalf("unexpected quarantine ruleset:\n%s", rules)
	}
	if _, err := RenderRoutedQuarantine(nil); err == nil {
		t.Fatal("expected empty quarantine device list to fail")
	}
	if _, err := RenderRoutedQuarantine([]string{"eth2;drop"}); err == nil {
		t.Fatal("expected invalid device name to fail")
	}
}

func TestRenderRoutedQuarantineDeterministicUnion(t *testing.T) {
	first, err := RenderRoutedQuarantine([]string{"eth2", "eth0", "eth2"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := RenderRoutedQuarantine([]string{"eth0", "eth2"})
	if err != nil || first != second || !strings.Contains(first, `elements = { "eth0", "eth2" }`) {
		t.Fatalf("quarantine union varies with arrival order: %v\n%s\n%s", err, first, second)
	}
}
