package main

import (
	"strconv"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
)

func runNFT(args []string) (any, error) {
	if len(args) == 0 || args[0] != "render" {
		return nil, errUsage
	}
	positional, asJSON, err := splitSimpleFlags("nft render", args[1:])
	if err != nil {
		return nil, err
	}
	options := formatOptions{json: asJSON}
	if len(positional) != 1 && len(positional) != 2 {
		return nil, errUsage
	}
	configPath := positional[0]
	if detectConfigFileMode(configPath) == modeRouted {
		if len(positional) != 1 {
			return nil, usageError("routed gateway nft render does not accept a TUN ifindex")
		}
		cfg, err := policy.ReadRoutedConfig(configPath)
		if err != nil {
			return nil, err
		}
		rules, err := firewall.RenderRoutedGuard(cfg)
		if err != nil {
			return nil, err
		}
		res := inspection{
			value: map[string]any{
				"config":          configPath,
				"mode":            "routed",
				"direct_networks": len(cfg.DirectPrefixes()),
				"rules":           rules,
			},
		}
		if !options.json {
			res.text = rules
		}
		return res, nil
	}
	config, err := policy.ReadConfig(configPath)
	if err != nil {
		return nil, err
	}
	approved, err := config.ReadApproved()
	if err != nil {
		return nil, err
	}
	var tunIndex uint64
	if len(positional) == 2 {
		tunIndex, err = strconv.ParseUint(positional[1], 10, 32)
		if err != nil {
			return nil, usageError("invalid TUN ifindex %q", positional[1])
		}
	}
	rules, err := firewall.RenderGuard(config, approved, uint32(tunIndex))
	if err != nil {
		return nil, err
	}
	res := inspection{
		value: map[string]any{
			"config":         configPath,
			"tun_ifindex":    uint32(tunIndex),
			"network_sha256": approved.NetworkSHA256,
			"rules":          rules,
		},
	}
	if !options.json {
		res.text = rules
	}
	return res, nil
}
