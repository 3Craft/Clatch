//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"

	"clatch-gateway/internal/health"
	"clatch-gateway/internal/native"
	"clatch-gateway/internal/policy"
)

func runHealth(args []string) (any, error) {
	options, request, specified, err := parseHealthArgs(args, true)
	if err != nil {
		return nil, err
	}
	target, err := resolveGatewayTarget(options.config, options.explicit, "")
	if err != nil {
		return nil, err
	}
	request.ConfigPath = target.Path
	defaults, err := health.ReadDefaults(target.Path)
	if err != nil {
		return failedHealth(options, request, err)
	}
	applyHealthDefaults(&request, specified, defaults, true)
	if target.Mode == modeSingleArm && (options.explicit || !request.Resolver.IsValid()) {
		config, err := policy.ReadConfig(target.Path)
		if err != nil && (options.explicit || !errors.Is(err, os.ErrNotExist)) {
			return failedHealth(options, request, err)
		}
		if err == nil && !request.Resolver.IsValid() {
			request.Resolver = health.LocalResolver(config)
		}
	}
	request.PrepareTUN = prepareNativeTUNExpectation
	report, err := health.Check(context.Background(), request)
	res := inspection{value: report}
	if !options.json {
		res.text = formatHealthReport(report)
	}
	return res, err
}

func prepareNativeTUNExpectation(path string) (*health.TUNProbeExpectation, error) {
	if path == "" {
		path = policy.DefaultConfigPath
	}
	config, err := policy.ReadConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // Connection-mark checks also support hosts without a Clatch profile.
	}
	if err != nil || !config.NativeTUN {
		return nil, err
	}
	approved, err := config.ReadApproved()
	if err != nil {
		return nil, err
	}
	tunnel, err := native.Identity(config)
	if err != nil {
		return nil, err
	}
	if tunnel.Ifindex == 0 {
		return nil, fmt.Errorf("native TUN is not bound")
	}
	if err := native.VerifyCapture(config, approved); err != nil {
		return nil, err
	}
	expect := health.TUNProbeExpectation{
		Egress:     config.Interface,
		Tunnel:     tunnel.Device,
		TUNIPv4:    netip.MustParseAddr(native.TUNIPv4),
		BypassMark: native.TUNBypassMark,
		Direct:     approved.Prefixes,
	}
	for _, prefix := range config.LocalPrefixes {
		if prefix.Addr().Is4() {
			if expect.Gateway.IsValid() {
				return nil, fmt.Errorf("native TUN expects one local IPv4 address")
			}
			expect.Gateway = prefix.Addr()
		}
	}
	return &expect, nil
}
