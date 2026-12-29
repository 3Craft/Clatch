package cli

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	"clatch-gateway/internal/winguard"
)

func runWindowsGuard(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError(commandIndex["windows"].Usage)
	}
	sub := args[0]
	switch sub {
	case "explain":
		return runWindowsExplain(args[1:])
	case "plan", "apply", "verify", "remove":
	default:
		return inspection{}, usageError(commandIndex["windows"].Usage)
	}
	var opts formatOptions
	var config string
	var yes bool
	fs := newFlagSet("windows " + sub)
	opts.bind(fs)
	if sub != "remove" {
		fs.StringVar(&config, "config", "", "Windows guard JSON file")
	}
	if sub == "apply" || sub == "remove" {
		fs.BoolVar(&yes, "yes", false, "confirm change")
	}
	flags, pos := splitMixedFlags(args[1:], map[string]bool{"--config": true, "--format": true})
	if err := fs.Parse(flags); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := opts.resolve()
	rep := inspection{jsonMode: jsonMode}
	if err != nil {
		return rep, err
	}
	if len(pos) != 0 || (sub != "remove" && config == "") || ((sub == "apply" || sub == "remove") && !yes) {
		return rep, usageError(commandIndex["windows "+sub].Usage)
	}
	if sub != "plan" && (runtime.GOOS != "windows" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64")) {
		return rep, unsupportedPlatformFor("windows "+sub, "64-bit Windows")
	}
	var cfg winguard.Config
	if sub != "remove" {
		cfg, err = winguard.ReadConfig(config)
		if err != nil {
			return rep, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var report winguard.Report
	switch sub {
	case "plan":
		report, err = winguard.Plan(cfg)
	case "apply":
		report, err = winguard.Apply(ctx, cfg)
	case "verify":
		report, err = winguard.Verify(ctx, cfg)
	case "remove":
		report, err = winguard.Remove(ctx)
	}
	if err != nil {
		return rep, err
	}
	rep.value = report
	switch sub {
	case "plan":
		interfaceText := "all interfaces"
		if cfg.ExcludedInterface != nil {
			interfaceText = fmt.Sprintf("excluding interface index %d (LUID %d)", cfg.ExcludedInterface.Index, cfg.ExcludedInterface.LUID)
		}
		rep.text = fmt.Sprintf("Windows host guard plan (%s)\nDirect IPv4 exceptions: %s\nIPv4 ranges to block: %d\nIPv6: block all destinations except ::1\nApply from a local console. Filters persist until updated or removed.\n", interfaceText, strings.Join(report.DirectCIDRs, ", "), report.IPv4Blocks)
	case "remove":
		rep.text = "Clatch Windows guard removed.\n"
	default:
		rep.text = fmt.Sprintf("Windows guard %s: active=%t, direct IPv4 exceptions: %s\n", sub, report.Active, strings.Join(report.DirectCIDRs, ", "))
	}
	return rep, nil
}
