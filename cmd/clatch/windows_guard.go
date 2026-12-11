package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"clatch-gateway/internal/winguard"
)

func readWindowsConfig(path string) (winguard.Config, error) {
	var cfg winguard.Config
	file, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("read Windows guard config: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return cfg, fmt.Errorf("trailing JSON in Windows guard config")
	}
	if cfg.DirectCIDRs == nil {
		return cfg, fmt.Errorf("Windows guard config requires a direct_cidrs array")
	}
	return cfg, nil
}

func runWindowsGuard(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError(commandIndex["windows"].Usage)
	}
	sub := args[0]
	switch sub {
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
		cfg, err = readWindowsConfig(config)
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
		rep.text = fmt.Sprintf("Windows host guard plan (all interfaces)\nDirect IPv4 exceptions: %s\nIPv4 ranges to block: %d\nIPv6: block all destinations except ::1\nApply from a local console. Filters persist until updated or removed.\n", strings.Join(report.DirectCIDRs, ", "), report.IPv4Blocks)
	case "remove":
		rep.text = "Clatch Windows guard removed.\n"
	default:
		rep.text = fmt.Sprintf("Windows guard %s: active=%t, direct IPv4 exceptions: %s\n", sub, report.Active, strings.Join(report.DirectCIDRs, ", "))
	}
	return rep, nil
}
