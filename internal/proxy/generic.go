package proxy

import (
	"fmt"

	"clatch-gateway/internal/policy"
)

func init() {
	registerAdapter(genericAdapter{})
}

// genericAdapter allows any proxy core that obeys Clatch's minimal data-plane contract
// (TPROXY port or managed clatch-tun device + outbound SO_MARK=128) to integrate without
// requiring a core-specific configuration schema parser.
type genericAdapter struct{}

func (genericAdapter) Kind() string { return "generic" }

func (genericAdapter) SupportsMode(mode string) bool { return mode == "tproxy" || mode == "tun" }

func (genericAdapter) ForbiddenEnvVars() []string { return nil }

func (genericAdapter) DropInUnsetEnv() []string { return nil }

func (genericAdapter) InspectContract(cfg policy.Config) (Contract, error) {
	if cfg.IsTUN() {
		if cfg.Proxy.TPROXYPort != 0 {
			return Contract{}, fmt.Errorf("generic TUN backend cannot set tproxy_port")
		}
		return Contract{
			Kind:       "generic",
			Mode:       "tun",
			TUNDevice:  ManagedTUNDevice,
			BypassMark: BypassMark,
		}, nil
	}
	if cfg.Proxy.TPROXYPort < 1024 {
		return Contract{}, fmt.Errorf("generic TPROXY backend requires tproxy_port >= 1024")
	}
	return Contract{
		Kind:       "generic",
		Mode:       "tproxy",
		TPROXYPort: cfg.Proxy.TPROXYPort,
		BypassMark: BypassMark,
	}, nil
}

func (genericAdapter) ValidateServiceArgs(_ policy.Config, _ []string) error {
	return nil
}

func (genericAdapter) BinaryCheck(_ policy.Config, _ []string) (BinaryCheckSpec, error) {
	return BinaryCheckSpec{Skip: true}, nil
}

func (genericAdapter) ExtractNodes(_ string) (NodeExtractResult, error) {
	return NodeExtractResult{}, fmt.Errorf("generic backend has no fixed config schema; supply --proxy-kind (xray-core|v2ray-core|mihomo|sing-box) or --file")
}
