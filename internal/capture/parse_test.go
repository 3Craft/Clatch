package capture

import (
	"slices"
	"testing"
)

func TestCaptureParseRoutesRulesAndStateValidation(t *testing.T) {
	localMode := mode{table: "clatch_tproxy", priority: "10048", routeDevice: "lo", local: true}
	if err := localMode.validateState(state{Config: "/etc/clatch/config.json", Port: 12345}); err != nil {
		t.Fatalf("expected valid local TPROXY state, got: %v", err)
	}
	if err := localMode.validateState(state{Config: "/etc/clatch/config.json", Port: 80}); err == nil {
		t.Fatal("expected privileged port < 1024 to be rejected")
	}

	tunMode := mode{table: "clatch_mihomo_tun", priority: "10049", routeDevice: "clatch-tun", local: false}
	if err := tunMode.validateState(state{Config: "/etc/clatch/config.json", Mode: "managed-tun", Ifindex: 7, Interface: "eth0"}); err != nil {
		t.Fatalf("expected valid managed-tun state, got: %v", err)
	}
	if err := tunMode.validateState(state{Config: "/etc/clatch/config.json", Mode: "mihomo-managed-tun", Ifindex: 7, Interface: "eth0"}); err != nil {
		t.Fatalf("expected legacy mihomo-managed-tun state compatibility, got: %v", err)
	}
	if err := tunMode.validateState(state{Config: "/etc/clatch/config.json", Mode: "mihomo-managed-tun", Ifindex: 0, Interface: "eth0"}); err == nil {
		t.Fatal("expected zero ifindex to be rejected")
	}

	if got := localMode.routeArgs("add"); !slices.Equal(got, []string{"-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "10048"}) {
		t.Fatalf("unexpected local routeArgs: %v", got)
	}
	if got := tunMode.routeArgs("del"); !slices.Equal(got, []string{"-4", "route", "del", "default", "dev", "clatch-tun", "table", "10049"}) {
		t.Fatalf("unexpected tun routeArgs: %v", got)
	}

	var res reserved
	routesJSON := []byte(`[{"type":"local","dst":"default","dev":"lo","table":"10048"}]`)
	if err := localMode.parseRoutesJSON(routesJSON, &res); err != nil || res.routes != 1 {
		t.Fatalf("expected valid route JSON, res=%+v err=%v", res, err)
	}
	badRoutesJSON := []byte(`[{"type":"unicast","dst":"default","dev":"eth0","table":"10048"}]`)
	if err := localMode.parseRoutesJSON(badRoutesJSON, &reserved{}); err == nil {
		t.Fatal("expected unrecognized route in reserved table to fail")
	}

	rulesJSON := []byte(`[{"priority":10048,"src":"all","fwmark":"0x40","fwmask":"0xc0","table":"10048"}]`)
	if err := localMode.parseRulesJSON(rulesJSON, &res); err != nil || res.rules != 1 {
		t.Fatalf("expected valid rule JSON, res=%+v err=%v", res, err)
	}
	badRulesJSON := []byte(`[{"priority":10048,"src":"all","fwmark":"0x80","fwmask":"0xc0","table":"10048"}]`)
	if err := localMode.parseRulesJSON(badRulesJSON, &reserved{}); err == nil {
		t.Fatal("expected mismatched fwmark rule to fail")
	}
}
