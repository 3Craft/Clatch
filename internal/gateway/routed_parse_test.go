package gateway

import "testing"

func TestRoutedParsers(t *testing.T) {
	if err := checkUCIFirewallOffloading("firewall.@defaults[0].flow_offloading='0'\nfirewall.@defaults[0].flow_offloading_hw='0'\n"); err != nil {
		t.Fatalf("expected disabled offloading to pass: %v", err)
	}
	if err := checkUCIFirewallOffloading("firewall.@defaults[0].flow_offloading='1'\n"); err == nil {
		t.Fatal("expected enabled flow_offloading to be rejected")
	}

	runningJSON := []byte(`{"bridger":{"instances":{"instance1":{"running":true}}}}`)
	stoppedJSON := []byte(`{"bridger":{"instances":{"instance1":{"running":false}}}}`)
	emptyJSON := []byte(`{}`)
	if !isUbusServiceRunning(runningJSON) {
		t.Fatal("expected running bridger service to be detected")
	}
	if isUbusServiceRunning(stoppedJSON) || isUbusServiceRunning(emptyJSON) {
		t.Fatal("expected stopped/absent bridger service to return false")
	}

	withFT, err := hasNFTFlowtable([]byte(`{"nftables":[{"flowtable":{"name":"ft"}}]}`))
	if err != nil || !withFT {
		t.Fatalf("expected flowtable to be detected, got (%v, %v)", withFT, err)
	}
	withoutFT, err := hasNFTFlowtable([]byte(`{"nftables":[{"table":{"name":"clatch_routed_wan"}}]}`))
	if err != nil || withoutFT {
		t.Fatalf("expected no flowtable, got (%v, %v)", withoutFT, err)
	}
}
