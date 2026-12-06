//go:build linux

package native

import (
	"fmt"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func VerifyCapture(config policy.Config, approved policy.Approved) error {
	if !config.IsNative() {
		return fmt.Errorf("configuration does not use native v2rayA")
	}
	table, ipv4, ipv6 := proxyTable, "whitelist", "whitelist6"
	if config.NativeTUN {
		table, ipv4, ipv6 = captureTable, "direct4", "direct6"
	}
	data, err := system.Command("", "nft", "--json", "list", "table", "inet", table)
	if err != nil {
		return err
	}
	return verifyCapturedNFTJSON(data, approved, ipv4, ipv6)
}
