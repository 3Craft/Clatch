package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeTempRoutedConfig(t *testing.T, cfg RoutedConfig) (string, error) {
	t.Helper()
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"schema":1,"networks":["198.51.100.10/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Policy = polPath
	cfgPath := filepath.Join(dir, "config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadRoutedConfig(cfgPath)
	return cfgPath, err
}

func baseRoutedConfig() RoutedConfig {
	return RoutedConfig{
		Schema:     1,
		LANDevices: []string{"br-lan"},
		LAN:        []string{"192.168.56.0/24"},
		Uplinks: []Uplink{
			{Network: "wan", Device: "eth0"},
			{Network: "wan2", Device: "eth1"},
		},
	}
}

func TestRoutedConfigHandoffDefaultDisabled(t *testing.T) {
	cfg := baseRoutedConfig()
	path, err := writeTempRoutedConfig(t, cfg)
	if err != nil {
		t.Fatalf("expected legacy routed config without handoff to validate: %v", err)
	}
	loaded, err := ReadRoutedConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Handoff.EffectiveMode() != HandoffModeDisabled {
		t.Fatalf("expected default mode disabled, got %q", loaded.Handoff.EffectiveMode())
	}
}

func TestRoutedConfigHandoffValidation(t *testing.T) {
	valid := baseRoutedConfig()
	valid.Handoff = &UplinkHandoffConfig{
		Mode:              HandoffModeObserve,
		PrimaryNetwork:    "wan2",
		BackupNetwork:     "wan",
		ProtectedPrefixes: []string{"10.0.0.0/8", "192.168.0.0/24"},
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		ProxyProcesses:    []string{"mihomo", "clash"},
		DebounceMS:        200,
		FailbackDrainSec:  15,
		EventLog:          "/tmp/clatch-handoff/events.ndjson",
		EventLogMaxBytes:  65536,
		Mihomo: &ExternalMihomoConfig{
			Controller:      "127.0.0.1:9090",
			SecretUCIOption: "openclash.config.dashboard_password",
			TimeoutMS:       1500,
			MaxRetries:      1,
		},
		ReadinessProbe: &HandoffProbeConfig{
			ProxyURL:               "http://127.0.0.1:7893",
			ProxyUsernameUCIOption: "openclash.@authentication[0].username",
			ProxyPasswordUCIOption: "openclash.@authentication[0].password",
			TargetURL:              "https://203.0.113.10/healthz",
			TargetIP:               "203.0.113.10",
			TimeoutMS:              2000,
			MaxWindowMS:            5000,
			RetryIntervalMS:        200,
		},
	}
	if _, err := writeTempRoutedConfig(t, valid); err != nil {
		t.Fatalf("valid handoff config rejected: %v", err)
	}
	// Transparent local proxy mode must also be accepted.
	trans := baseRoutedConfig()
	hTrans := *valid.Handoff
	pTrans := *valid.Handoff.ReadinessProbe
	pTrans.ProxyURL = "transparent"
	hTrans.ReadinessProbe = &pTrans
	trans.Handoff = &hTrans
	if _, err := writeTempRoutedConfig(t, trans); err != nil {
		t.Fatalf("transparent readiness_probe rejected: %v", err)
	}

	invalidCases := []struct {
		name   string
		mutate func(*UplinkHandoffConfig)
	}{
		{"bad_mode", func(h *UplinkHandoffConfig) { h.Mode = "auto" }},
		{"unknown_primary", func(h *UplinkHandoffConfig) { h.PrimaryNetwork = "usb99" }},
		{"same_primary_backup", func(h *UplinkHandoffConfig) { h.BackupNetwork = h.PrimaryNetwork }},
		{"ipv6_proxy_endpoint", func(h *UplinkHandoffConfig) { h.ProxyEndpoints = []string{"2001:db8::/32"} }},
		{"bad_process_name", func(h *UplinkHandoffConfig) { h.ProxyProcesses = []string{"bad;cmd"} }},
		{"debounce_too_low", func(h *UplinkHandoffConfig) { h.DebounceMS = 10 }},
		{"drain_negative", func(h *UplinkHandoffConfig) { h.FailbackDrainSec = -1 }},
		{"relative_event_log", func(h *UplinkHandoffConfig) { h.EventLog = "relative/events.ndjson" }},
		{"non_loopback_mihomo", func(h *UplinkHandoffConfig) { h.Mihomo.Controller = "192.168.56.1:9090" }},
		{"both_secret_sources", func(h *UplinkHandoffConfig) { h.Mihomo.SecretFile = "/etc/clatch/mihomo.secret" }},
		{"bad_uci_option", func(h *UplinkHandoffConfig) { h.Mihomo.SecretUCIOption = "openclash.config.pass;id" }},
		{"non_loopback_probe_proxy", func(h *UplinkHandoffConfig) { h.ReadinessProbe.ProxyURL = "http://192.168.56.1:7893" }},
		{"embedded_probe_proxy_user", func(h *UplinkHandoffConfig) { h.ReadinessProbe.ProxyURL = "http://user:pass@127.0.0.1:7893" }},
		{"probe_auth_file_and_uci", func(h *UplinkHandoffConfig) { h.ReadinessProbe.ProxyAuthFile = "/etc/clatch/probe.auth" }},
		{"probe_relative_auth_file", func(h *UplinkHandoffConfig) {
			h.ReadinessProbe.ProxyUsernameUCIOption = ""
			h.ReadinessProbe.ProxyPasswordUCIOption = ""
			h.ReadinessProbe.ProxyAuthFile = "probe.auth"
		}},
		{"probe_unpaired_uci_user", func(h *UplinkHandoffConfig) { h.ReadinessProbe.ProxyPasswordUCIOption = "" }},
		{"probe_bad_uci_option", func(h *UplinkHandoffConfig) { h.ReadinessProbe.ProxyUsernameUCIOption = "openclash.@auth[0].user;id" }},
		{"bad_probe_target_ip", func(h *UplinkHandoffConfig) { h.ReadinessProbe.TargetIP = "2001:db8::1" }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseRoutedConfig()
			hCopy := *valid.Handoff
			mCopy := *valid.Handoff.Mihomo
			pCopy := *valid.Handoff.ReadinessProbe
			hCopy.Mihomo = &mCopy
			hCopy.ReadinessProbe = &pCopy
			tc.mutate(&hCopy)
			c.Handoff = &hCopy
			if _, err := writeTempRoutedConfig(t, c); err == nil {
				t.Fatalf("expected invalid handoff config (%s) to fail validation", tc.name)
			}
		})
	}
}
