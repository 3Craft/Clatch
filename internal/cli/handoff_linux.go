//go:build linux

package cli

import (
	"context"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/handoff"
	"clatch-gateway/internal/policy"
)

func runHandoff(args []string, stdout io.Writer) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch handoff status|run|probe [CONFIG] [--config CONFIG] [--json]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "status":
		return runHandoffStatus(rest)
	case "run":
		return runHandoffRun(rest, stdout)
	case "probe":
		return runHandoffProbe(rest)
	default:
		return inspection{}, usageError(fmt.Sprintf("unknown handoff subcommand %q (expected status, run, or probe)", sub))
	}
}

func loadRoutedConfigForHandoff(cmdName string, args []string) (string, policy.RoutedConfig, formatOptions, []string, error) {
	var fmtOpts formatOptions
	var cfgFlag, owrtFlag string
	fs := newFlagSet(cmdName)
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for routed config")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true, "--openwrt": true})
	if err := fs.Parse(fArgs); err != nil {
		return "", policy.RoutedConfig{}, fmtOpts, nil, usageError(err.Error())
	}
	if cfgFlag != "" && owrtFlag != "" {
		return "", policy.RoutedConfig{}, fmtOpts, nil, usageError("specify either --config or --openwrt, not both")
	}
	cfgPath := cfgFlag
	if cfgPath == "" {
		cfgPath = owrtFlag
	}
	explicit := cfgPath != ""
	if !explicit && len(pos) > 0 {
		cfgPath = pos[0]
		pos = pos[1:]
		explicit = true
	}
	resolved, _, exists := policy.ResolveConfigPath(cfgPath, explicit)
	if !exists {
		return "", policy.RoutedConfig{}, fmtOpts, nil, fmt.Errorf("config file not found: %s", resolved)
	}
	cfg, err := policy.ReadRoutedConfig(resolved)
	if err != nil {
		return "", policy.RoutedConfig{}, fmtOpts, nil, err
	}
	return resolved, cfg, fmtOpts, pos, nil
}

func runHandoffStatus(args []string) (inspection, error) {
	cfgPath, cfg, fmtOpts, pos, err := loadRoutedConfigForHandoff("handoff status", args)
	if err != nil {
		return inspection{jsonMode: wantJSON(args)}, err
	}
	if len(pos) > 0 {
		return inspection{jsonMode: wantJSON(args)}, usageError("handoff status takes at most one positional config path")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	coord, err := handoff.NewLinuxCoordinator(cfgPath, cfg, nil, "")
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	rep, err := coord.InspectStatus(context.Background(), cfgPath)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Routed uplink handoff (%s)\n", rep.Config)
	fmt.Fprintf(&b, "Mode: %s (effective: %s, handover_confirmed=%t)\n", rep.Mode, rep.EffectiveMode, rep.HandoverConfirmed)
	fmt.Fprintf(&b, "Active uplink: %s (%s, ifindex=%d)\n", rep.ActiveUplink.Network, rep.ActiveUplink.Device, rep.ActiveUplink.Ifindex)
	fmt.Fprintf(&b, "Target guard: protected=%t common_ok=%t\n", rep.Guard.Protected, rep.Guard.CommonOK)
	if rep.Mihomo.Configured {
		fmt.Fprintf(&b, "External Mihomo: reachable=%t version=%s connections=%d evidence_available=%t\n",
			rep.Mihomo.Reachable, rep.Mihomo.Version, rep.Mihomo.ConnectionCount, rep.Mihomo.EvidenceAvailable)
		if rep.Mihomo.AttributionNote != "" {
			fmt.Fprintf(&b, "Note: %s\n", rep.Mihomo.AttributionNote)
		}
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	for _, issue := range rep.Issues {
		fmt.Fprintf(&b, "Issue: %s\n", issue)
	}
	return inspection{jsonMode: jsonMode, value: rep, text: b.String()}, nil
}

func runHandoffRun(args []string, stdout io.Writer) (inspection, error) {
	var fmtOpts formatOptions
	var cfgFlag, owrtFlag, modeOverride string
	var pollSecs int
	var once bool
	fs := newFlagSet("handoff run")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for routed config")
	fs.StringVar(&modeOverride, "mode", "", "override mode (observe or active)")
	fs.IntVar(&pollSecs, "poll-interval", 5, "fallback reconciliation interval in seconds")
	fs.BoolVar(&once, "once", false, "run one baseline and status pass then exit")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--config": true, "--openwrt": true, "--mode": true, "--poll-interval": true,
	})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{jsonMode: wantJSON(args)}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if cfgFlag != "" && owrtFlag != "" {
		return inspection{jsonMode: jsonMode}, usageError("specify either --config or --openwrt, not both")
	}
	cfgPath := cfgFlag
	if cfgPath == "" {
		cfgPath = owrtFlag
	}
	explicit := cfgPath != ""
	if !explicit && len(pos) > 0 {
		cfgPath = pos[0]
		pos = pos[1:]
		explicit = true
	}
	if len(pos) > 0 {
		return inspection{jsonMode: jsonMode}, usageError("handoff run takes at most one positional config path")
	}
	resolved, _, exists := policy.ResolveConfigPath(cfgPath, explicit)
	if !exists {
		return inspection{jsonMode: jsonMode}, fmt.Errorf("config file not found: %s", resolved)
	}
	cfg, err := policy.ReadRoutedConfig(resolved)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var stream io.Writer
	if jsonMode {
		stream = stdout
	}
	coord, err := handoff.NewLinuxCoordinator(resolved, cfg, stream, modeOverride)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	if once {
		rep, err := coord.InspectStatus(context.Background(), resolved)
		if err != nil {
			return inspection{jsonMode: jsonMode}, err
		}
		return inspection{
			jsonMode: jsonMode,
			value:    rep,
			text:     fmt.Sprintf("Handoff baseline check complete: mode=%s effective=%s active=%s/%s protected=%t\n", rep.Mode, rep.EffectiveMode, rep.ActiveUplink.Network, rep.ActiveUplink.Device, rep.Guard.Protected),
		}, nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := handoff.RunLinuxDaemon(ctx, coord, time.Duration(pollSecs)*time.Second); err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return inspection{jsonMode: jsonMode}, nil
}

func runHandoffProbe(args []string) (inspection, error) {
	_, cfg, fmtOpts, pos, err := loadRoutedConfigForHandoff("handoff probe", args)
	if err != nil {
		return inspection{jsonMode: wantJSON(args)}, err
	}
	if len(pos) > 0 {
		return inspection{jsonMode: wantJSON(args)}, usageError("handoff probe takes at most one positional config path")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	start := time.Now()
	res := (handoff.DefaultProber{}).Probe(context.Background(), cfg, start)
	var b strings.Builder
	fmt.Fprintf(&b, "Handoff readiness probe: succeeded=%t direct_forbidden=%t attempts=%d confidence=%s\n",
		res.Succeeded, res.DirectForbidden, res.Attempts, res.Confidence)
	if res.LocalProxyTCPMS != nil {
		fmt.Fprintf(&b, "Local proxy TCP connect: %dms\n", *res.LocalProxyTCPMS)
	}
	if res.ProxyTCPMS != nil {
		fmt.Fprintf(&b, "Proxy TCP connect: %dms\n", *res.ProxyTCPMS)
	}
	if res.ProxyReadyMS != nil {
		fmt.Fprintf(&b, "First successful response: %dms (HTTP %d)\n", *res.ProxyReadyMS, res.HTTPStatus)
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", res.Error)
	}
	code := 0
	if !res.Succeeded {
		code = 1
	}
	return inspection{jsonMode: jsonMode, value: res, text: b.String(), exitCode: code}, nil
}
