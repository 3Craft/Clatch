package gateway

import (
	"encoding/json"
	"fmt"
	"strings"
)

func checkUCIFirewallOffloading(uciOutput string) error {
	for line := range strings.SplitSeq(uciOutput, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && (strings.HasSuffix(key, ".flow_offloading") ||
			strings.HasSuffix(key, ".flow_offloading_hw")) &&
			strings.Trim(value, "'\"") != "0" {
			return fmt.Errorf("disable flow offloading before bringing up a guarded uplink")
		}
	}
	return nil
}

func isUbusServiceRunning(data []byte) bool {
	var services map[string]struct {
		Instances map[string]struct {
			Running bool `json:"running"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(data, &services); err != nil {
		return false
	}
	for _, svc := range services {
		for _, inst := range svc.Instances {
			if inst.Running {
				return true
			}
		}
	}
	return false
}

func hasNFTFlowtable(data []byte) (bool, error) {
	var nft struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &nft); err != nil {
		return false, err
	}
	for _, object := range nft.Objects {
		if _, found := object["flowtable"]; found {
			return true, nil
		}
	}
	return false, nil
}
