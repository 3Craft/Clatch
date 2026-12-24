package cli

import (
	"context"
	"fmt"
	"io"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

// BuildInfo holds the release metadata injected by the executable at link time.
type BuildInfo struct {
	Version   string
	Commit    string
	BuildTime string
}

type versionInfo struct {
	Version          string `json:"version"`
	Commit           string `json:"commit,omitempty"`
	BuildTime        string `json:"build_time,omitempty"`
	GOOS             string `json:"goos"`
	GOARCH           string `json:"goarch"`
	GoVersion        string `json:"go_version"`
	EmbeddedBPF      bool   `json:"embedded_bpf"`
	CLISchemaVersion int    `json:"cli_schema_version"`
}

func (b BuildInfo) resolvedVersion() versionInfo {
	v, c := b.Version, b.Commit
	if bi, ok := debug.ReadBuildInfo(); ok {
		if (v == "" || v == "dev") && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			v = bi.Main.Version
		}
		if c == "" {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && len(s.Value) >= 7 {
					c = s.Value[:7]
				}
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	return versionInfo{
		Version: v, Commit: c, BuildTime: b.BuildTime,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(),
		EmbeddedBPF: guard.EmbeddedBPF(), CLISchemaVersion: cliSchemaVersion,
	}
}

func (c Command) runVersion(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var short bool
	fs := newFlagSet("version")
	fmtOpts.bind(fs)
	fs.BoolVar(&short, "short", false, "print version string only")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("version takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	info := c.Build.resolvedVersion()
	if short {
		return inspection{jsonMode: jsonMode, value: info, text: info.Version + "\n"}, nil
	}
	extra := ""
	if info.Commit != "" {
		extra = " (" + info.Commit + ")"
	}
	text := fmt.Sprintf("Clatch %s%s [%s/%s, embedded_bpf=%t]\n", info.Version, extra, info.GOOS, info.GOARCH, info.EmbeddedBPF)
	return inspection{jsonMode: jsonMode, value: info, text: text}, nil
}

func (c Command) runStatus(args []string) (inspection, error) {
	opts, err := readOptions("status", args, true)
	if err != nil {
		return inspection{}, err
	}
	rep, err := c.Engine.Status(context.Background(), opts.config, opts.explicit)
	if err != nil {
		return checkReport(opts, nil, "", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Clatch is %s (%s / %s)\n", rep.State, rep.Mode, rep.GuardMode)
	fmt.Fprintf(&b, "Config: %s\n", rep.Config)
	if rep.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", rep.Summary)
	}
	if watch, ok := rep.Details["watch_service"].(string); ok {
		fmt.Fprintf(&b, "Watch service: %s\n", watch)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	for _, issue := range rep.Issues {
		fmt.Fprintf(&b, "Issue: %s\n", issue)
	}
	writeNextSteps(&b, rep.NextSteps)
	code := 0
	if opts.strict && rep.State != "healthy" {
		code = 1
	}
	return inspection{jsonMode: opts.json, value: rep, text: b.String(), exitCode: code}, nil
}

func (c Command) runGuard(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch guard verify|ensure|prepare|gc ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "verify":
		// Support 3-positional OpenWrt single-uplink `guard verify CONFIG NETWORK DEVICE` on Linux.
		fArgs, pos := splitMixedFlags(rest, map[string]bool{"--format": true, "--config": true, "--openwrt": true})
		if len(pos) == 3 {
			return runGuardVerifySingleUplink(fArgs, pos)
		}
		opts, err := readOptions("guard verify", rest, false)
		if err != nil {
			return inspection{}, err
		}
		rep, err := c.Engine.Verify(context.Background(), opts.config, opts.explicit)
		if err != nil {
			return checkReport(opts, nil, "", err)
		}
		var b strings.Builder
		if rep.Passed {
			fmt.Fprintf(&b, "Guard verification: PASSED (%s / %s)\n", rep.Mode, rep.GuardMode)
			return inspection{jsonMode: opts.json, value: rep, text: b.String()}, nil
		}
		fmt.Fprintf(&b, "Guard verification: FAILED (%s / %s)\n", rep.Mode, rep.GuardMode)
		for _, issue := range rep.Issues {
			fmt.Fprintf(&b, "  - %s\n", issue)
		}
		return inspection{jsonMode: opts.json, value: rep, text: b.String(), exitCode: 1}, fmt.Errorf("guard verification failed")
	case "prepare", "ensure", "gc":
		return runLinuxGuardSubcommand(sub, rest)
	default:
		return inspection{}, usageError(fmt.Sprintf("unknown guard subcommand %q", sub))
	}
}

func (c Command) runStats(args []string) (inspection, error) {
	opts, err := readOptions("stats", args, false)
	if err != nil {
		return inspection{}, err
	}
	rep, err := c.Engine.Stats(context.Background(), opts.config, opts.explicit)
	if err != nil {
		return inspection{jsonMode: opts.json}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Clatch egress counters (%s / %s)\n", rep.Mode, rep.GuardMode)
	fmt.Fprintf(&b, "Totals: allow=%d deny=%d\n", rep.AllowTotal, rep.DenyTotal)
	keys := make([]string, 0, len(rep.Counters))
	for k := range rep.Counters {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "  %-22s %d\n", k, rep.Counters[k])
	}
	return inspection{jsonMode: opts.json, value: rep, text: b.String()}, nil
}

func (c Command) runReload(args []string) (inspection, error) {
	opts, err := readOptions("reload", args, false)
	if err != nil {
		return inspection{}, err
	}
	res, err := c.Engine.Reload(context.Background(), opts.config, opts.explicit)
	if err != nil {
		return inspection{jsonMode: opts.json}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Reloaded Clatch guard (%d direct CIDRs)\n", res.DirectNetworks)
	fmt.Fprintf(&b, "Config: %s\nPolicy: %s\n", res.Config, res.Policy)
	if res.Anchor != "" {
		fmt.Fprintf(&b, "Anchor: %s (tun=%v)\n", res.Anchor, res.TUNDevices)
	}
	for _, u := range res.Uplinks {
		fmt.Fprintf(&b, "  Uplink %s (%s): %s\n", u.Network, u.Device, u.Status)
	}
	return inspection{jsonMode: opts.json, value: res, text: b.String()}, nil
}

func (c Command) runPause(args []string) (inspection, error) {
	if len(args) > 0 && args[0] == "_watchdog" {
		var cfgPath, nonce string
		var waitSecs int64
		fs := newFlagSet("pause _watchdog")
		fs.StringVar(&cfgPath, "config", policy.DefaultConfigPath, "")
		fs.StringVar(&nonce, "nonce", "", "")
		fs.Int64Var(&waitSecs, "wait", 0, "")
		if err := fs.Parse(args[1:]); err != nil {
			return inspection{}, usageError(err.Error())
		}
		if waitSecs > 0 {
			time.Sleep(time.Duration(waitSecs) * time.Second)
		}
		_, err := c.Engine.Resume(context.Background(), engine.ResumeOptions{
			ConfigPath:    cfgPath,
			ExpectedNonce: nonce,
		}, true)
		return inspection{}, err
	}

	var fmtOpts formatOptions
	var cfgFlag, owrtFlag, forFlag, reason string
	var untilResume, persist, stopCapture bool
	fs := newFlagSet("pause")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for --config")
	fs.StringVar(&forFlag, "for", "", "auto-resume timeout duration (default 15m)")
	fs.BoolVar(&untilResume, "until-resume", false, "pause indefinitely until manual resume")
	fs.BoolVar(&persist, "persist", false, "persist pause lease across reboots")
	fs.BoolVar(&stopCapture, "stop-capture", false, "also stop Clatch-managed TPROXY/TUN capture")
	fs.StringVar(&reason, "reason", "", "optional pause reason")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--config": true, "--openwrt": true, "--for": true, "--reason": true,
	})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(fmt.Sprintf("%v (see `clatch pause --help`)", err))
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if cfgFlag != "" && owrtFlag != "" {
		return inspection{}, usageError("pass either --config or --openwrt, not both")
	}
	flagCfg := cfgFlag
	if flagCfg == "" {
		flagCfg = owrtFlag
	}
	if len(pos) > 1 || (len(pos) == 1 && flagCfg != "") {
		return inspection{}, usageError("usage: clatch pause [CONFIG] [--config CONFIG] [--for DURATION] [--until-resume] [--persist] [--stop-capture] [--reason TEXT]")
	}
	if forFlag != "" && untilResume {
		return inspection{}, usageError("cannot combine --for with --until-resume")
	}
	var dur time.Duration
	if !untilResume {
		if forFlag == "" {
			dur = pause.DefaultDuration
		} else {
			d, parseErr := time.ParseDuration(forFlag)
			if parseErr != nil || d <= 0 {
				return inspection{}, usageError(fmt.Sprintf("invalid --for duration %q (expected positive duration like 15m or 1h)", forFlag))
			}
			dur = d
		}
	}
	cfgPath := flagCfg
	explicit := flagCfg != "" || len(pos) == 1
	if len(pos) == 1 {
		cfgPath = pos[0]
	}

	rep, err := c.Engine.Pause(context.Background(), engine.PauseOptions{
		ConfigPath:  cfgPath,
		Duration:    dur,
		UntilResume: untilResume,
		Persist:     persist,
		StopCapture: stopCapture,
		Reason:      strings.TrimSpace(reason),
	}, explicit)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var b strings.Builder
	if rep.ExpiresAt != "" {
		fmt.Fprintf(&b, "Clatch guard paused (%s / %s) for %s (until %s)\n", rep.Mode, rep.GuardMode, rep.Remaining, rep.ExpiresAt)
	} else {
		fmt.Fprintf(&b, "Clatch guard paused (%s / %s) until manual resume\n", rep.Mode, rep.GuardMode)
	}
	fmt.Fprintf(&b, "Config: %s\n", rep.Config)
	if rep.Persist {
		b.WriteString("Scope:  persistent across reboots (--persist)\n")
	} else {
		b.WriteString("Scope:  current boot only (resets to fail-closed on reboot)\n")
	}
	if rep.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", rep.Reason)
	}
	for _, act := range rep.Actions {
		fmt.Fprintf(&b, "  - %s\n", act)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	if rep.ResumeCommand != "" {
		fmt.Fprintf(&b, "Resume: %s\n", rep.ResumeCommand)
	}
	return inspection{jsonMode: jsonMode, value: rep, text: b.String()}, nil
}

func (c Command) runResume(args []string) (inspection, error) {
	opts, err := readOptions("resume", args, false)
	if err != nil {
		return inspection{}, err
	}
	rep, err := c.Engine.Resume(context.Background(), engine.ResumeOptions{
		ConfigPath: opts.config,
	}, opts.explicit)
	if err != nil {
		return inspection{jsonMode: opts.json}, err
	}
	var b strings.Builder
	if rep.WasPaused {
		fmt.Fprintf(&b, "Clatch guard resumed (%s / %s)\n", rep.Mode, rep.GuardMode)
	} else {
		fmt.Fprintf(&b, "Clatch guard active (%s / %s; was not paused)\n", rep.Mode, rep.GuardMode)
	}
	fmt.Fprintf(&b, "Config: %s\n", rep.Config)
	for _, act := range rep.Actions {
		fmt.Fprintf(&b, "  - %s\n", act)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	return inspection{jsonMode: opts.json, value: rep, text: b.String()}, nil
}

func (c Command) runUninstall(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var cfgFlag string
	var keepConfig, apply bool
	fs := newFlagSet("uninstall")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.BoolVar(&keepConfig, "keep-config", false, "keep config files")
	fs.BoolVar(&apply, "yes", false, "apply uninstall")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(pos) > 1 || (len(pos) == 1 && cfgFlag != "") {
		return inspection{}, usageError("usage: clatch uninstall [--config CONFIG] [--keep-config] [--yes]")
	}
	explicit := cfgFlag != "" || len(pos) == 1
	cfgPath := cfgFlag
	if len(pos) == 1 {
		cfgPath = pos[0]
	}
	rep, err := c.Engine.Uninstall(context.Background(), engine.UninstallOptions{
		ConfigPath: cfgPath, KeepConfig: keepConfig, Apply: apply,
	}, explicit)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var b strings.Builder
	if rep.Applied {
		fmt.Fprintf(&b, "Clatch uninstalled (%s)\n", rep.Mode)
	} else {
		fmt.Fprintf(&b, "Clatch uninstall preview (dry run) [%s]\n", rep.Mode)
	}
	for _, act := range rep.Actions {
		fmt.Fprintf(&b, "  - %s\n", act)
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "Warning: %s\n", w)
	}
	if !rep.Applied {
		b.WriteString("Re-run with --yes to apply uninstall.\n")
	}
	return inspection{jsonMode: jsonMode, value: rep, text: b.String()}, nil
}

func (c Command) runWatch(args []string, stdout io.Writer) (inspection, error) {
	var fmtOpts formatOptions
	var cfgFlag, dnsServer string
	interval := 3
	var once, syncMihomo bool
	fs := newFlagSet("watch")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.Func("interval", "polling interval in seconds", func(value string) error {
		seconds, err := strconv.Atoi(value)
		if err != nil {
			// Older LaunchDaemons used Duration.String(), e.g. 3s or 1m5s.
			d, parseErr := time.ParseDuration(value)
			if parseErr != nil || d <= 0 || d%time.Second != 0 || d.String() != value {
				return fmt.Errorf("expected whole seconds")
			}
			seconds = int(d / time.Second)
		}
		interval = seconds
		return nil
	})
	fs.BoolVar(&once, "once", false, "run one pass")
	fs.BoolVar(&syncMihomo, "sync-mihomo", false, "auto-sync Mihomo nodes")
	fs.StringVar(&dnsServer, "dns", "", "DNS server for Mihomo domain resolution")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true, "--interval": true, "--dns": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(pos) > 1 || (len(pos) == 1 && cfgFlag != "") {
		return inspection{}, usageError("usage: clatch watch [CONFIG] [--config CONFIG] [--interval SECS] [--once] [--sync-mihomo]")
	}
	explicit := cfgFlag != "" || len(pos) == 1
	cfgPath := cfgFlag
	if len(pos) == 1 {
		cfgPath = pos[0]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err = c.Engine.Watch(ctx, engine.WatchOptions{
		ConfigPath: cfgPath, Interval: interval, Once: once,
		SyncMihomo: syncMihomo, DNSServer: dnsServer, JSON: jsonMode,
	}, explicit, stdout)
	return inspection{jsonMode: jsonMode}, err
}

type explainReport = engine.ExplainReport

func (c Command) runExplain(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var cfgFlag, owrtFlag string
	var live bool
	fs := newFlagSet("explain")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for --config")
	fs.BoolVar(&live, "live", false, "verify against live kernel/PF state")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true, "--openwrt": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if cfgFlag != "" && owrtFlag != "" {
		return inspection{}, usageError("pass either --config or --openwrt, not both")
	}
	if len(pos) != 1 {
		return inspection{}, usageError("usage: clatch explain IP [--config CONFIG] [--live] [--json]")
	}
	cfgPath := cfgFlag
	if cfgPath == "" {
		cfgPath = owrtFlag
	}
	rep, err := c.Engine.Explain(context.Background(), cfgPath, cfgPath != "", pos[0], live)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Address:     %s\nDecision:    %s\nMode:        %s (%s)\n", rep.Verdict.Address, rep.Verdict.Decision, rep.Mode, rep.GuardMode)
	if rep.Verdict.MatchedPrefix != "" {
		fmt.Fprintf(&b, "Match:       %s [%s]\n", rep.Verdict.MatchedPrefix, strings.Join(rep.Verdict.Flags, ", "))
	}
	fmt.Fprintf(&b, "Explanation: %s\n", rep.Verdict.Explanation)
	if rep.Live && rep.LiveMatch != nil {
		fmt.Fprintf(&b, "Live check:  matches_config=%t\n", *rep.LiveMatch)
	}
	writeNextSteps(&b, rep.NextSteps)
	return inspection{jsonMode: jsonMode, value: rep, text: b.String()}, nil
}

func runConfig(args []string) (inspection, error) {
	if len(args) == 0 || args[0] != "check" {
		return inspection{}, usageError("usage: clatch config check [CONFIG] [--config CONFIG] [--json]")
	}
	opts, err := readOptions("config check", args[1:], false)
	if err != nil {
		return inspection{}, err
	}
	resolved, _, exists := policy.ResolveConfigPath(opts.config, opts.explicit)
	if !exists {
		return checkReport(opts, nil, "", fmt.Errorf("config file not found: %s", resolved))
	}
	cfg, err := policy.LoadConfig(resolved)
	if err != nil {
		return checkReport(opts, nil, "", err)
	}
	prefixes, err := cfg.DirectPrefixes()
	if err != nil {
		return checkReport(opts, nil, "", err)
	}
	entries, _, err := cfg.ExplainData()
	if err != nil {
		return checkReport(opts, nil, "", err)
	}
	if len(entries) > policy.MaxPolicyEntries {
		return checkReport(opts, nil, "", fmt.Errorf("policy entries (%d) exceed kernel limit (%d)", len(entries), policy.MaxPolicyEntries))
	}
	summary := map[string]any{
		"ok": true, "passed": true, "config": cfg.Path, "mode": string(cfg.Mode),
		"guard_mode": cfg.GuardMode(), "policy": cfg.PolicyPath(),
		"direct_networks": len(prefixes), "policy_entries": len(entries),
		"network_sha256": policy.Digest(prefixes),
	}
	text := fmt.Sprintf("Configuration is valid (%s / %s)\nConfig: %s\nPolicy: %s (%d direct CIDRs, sha256=%s)\n",
		cfg.Mode, cfg.GuardMode(), cfg.Path, cfg.PolicyPath(), len(prefixes), shortSHA(policy.Digest(prefixes)))
	return inspection{jsonMode: opts.json, value: summary, text: text}, nil
}

type doctorReport struct {
	Passed    bool                  `json:"passed"`
	OK        bool                  `json:"ok"`
	HostOS    string                `json:"host_os"`
	HostArch  string                `json:"host_arch"`
	Checks    []deploy.ProfileCheck `json:"checks"`
	NextSteps []string              `json:"next_steps,omitempty"`
}

func runDoctor(args []string) (inspection, error) {
	var fmtOpts formatOptions
	var cfgFlag, profileFlag, owrtFlag string
	fs := newFlagSet("doctor")
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&profileFlag, "profile", "", "install profile path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy routed config path")
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true, "--profile": true, "--openwrt": true})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("doctor takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	rep := doctorReport{Passed: true, OK: true, HostOS: runtime.GOOS, HostArch: runtime.GOARCH}
	rep.Checks = append(rep.Checks, runHostDoctorChecks()...)
	checkedPins := make(map[string]bool)
	checkCfg := func(id, path string) {
		cfg, err := policy.LoadConfig(path)
		if err != nil {
			rep.Checks = append(rep.Checks, deploy.ProfileCheck{ID: id, Status: "fail", Message: path + ": " + err.Error()})
			return
		}
		prefixes, pErr := cfg.DirectPrefixes()
		if pErr != nil {
			rep.Checks = append(rep.Checks, deploy.ProfileCheck{ID: id, Status: "fail", Message: path + ": " + pErr.Error()})
			return
		}
		rep.Checks = append(rep.Checks, deploy.ProfileCheck{
			ID: id, Status: "pass",
			Message: fmt.Sprintf("%s (%s, %d direct CIDRs)", path, cfg.Mode, len(prefixes)),
		})
		if cfg.Mode == policy.ModeRouted && !checkedPins[path] {
			checkedPins[path] = true
			rep.Checks = append(rep.Checks, doctorRoutedPins(path)...)
		}
	}
	if cfgFlag != "" {
		checkCfg("config.check", cfgFlag)
	} else if p, _, exists := policy.ResolveConfigPath("", false); exists {
		checkCfg("config.check", p)
	}
	if owrtFlag != "" {
		checkCfg("openwrt.check", owrtFlag)
	}
	if profileFlag != "" {
		rep.Checks = append(rep.Checks, checkDoctorProfile(profileFlag)...)
	}
	for _, c := range rep.Checks {
		if c.Status == "fail" {
			rep.Passed = false
			rep.OK = false
		}
	}
	var b strings.Builder
	status := "PASSED"
	if !rep.Passed {
		status = "FAILED"
	}
	fmt.Fprintf(&b, "Clatch doctor: %s (%s/%s)\n", status, rep.HostOS, rep.HostArch)
	for _, c := range rep.Checks {
		fmt.Fprintf(&b, "  [%-4s] %-22s %s\n", strings.ToUpper(c.Status), c.ID, c.Message)
		if c.Hint != "" {
			fmt.Fprintf(&b, "         %s\n", c.Hint)
		}
	}
	code := 0
	if !rep.Passed {
		code = 1
	}
	return inspection{jsonMode: jsonMode, value: rep, text: b.String(), exitCode: code}, nil
}

func (c Command) runUpgrade(args []string) (inspection, error) {
	var fmtOpts formatOptions
	opts := deploy.UpgradeOptions{CurrentVersion: c.Build.resolvedVersion().Version}
	fs := newFlagSet("upgrade")
	fmtOpts.bind(fs)
	fs.StringVar(&opts.ConfigPath, "config", "", "config path")
	fs.StringVar(&opts.TargetPath, "target", "", "target binary path")
	fs.StringVar(&opts.FromFile, "from", "", "local binary path")
	fs.StringVar(&opts.ToVersion, "to", "", "target release tag")
	fs.StringVar(&opts.Repo, "repo", "", "GitHub owner/repo")
	fs.StringVar(&opts.ProxyURL, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL")
	fs.StringVar(&opts.BackupDir, "backup-dir", "", "backup directory")
	fs.BoolVar(&opts.CheckOnly, "check", false, "check only")
	fs.BoolVar(&opts.Force, "force", false, "force reinstall")
	fs.BoolVar(&opts.SkipVerify, "skip-verify", false, "skip guard verify")
	fArgs, pos := splitMixedFlags(args, map[string]bool{
		"--format": true, "--config": true, "--target": true, "--from": true,
		"--to": true, "--repo": true, "--proxy": true, "--backup-dir": true,
	})
	if err := fs.Parse(fArgs); err != nil || len(pos) > 0 {
		if err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, usageError("upgrade takes no positional arguments")
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	opts.ConfigExplicit = opts.ConfigPath != ""
	res, err := deploy.Upgrade(context.Background(), opts)
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Clatch upgrade: %s (current=%s target=%s)\n", res.State, res.CurrentVersion, res.TargetVersion)
	if res.BinaryPath != "" {
		fmt.Fprintf(&b, "Binary: %s (sha256=%s)\n", res.BinaryPath, shortSHA(res.NewSHA256))
	}
	if res.BackupPath != "" {
		fmt.Fprintf(&b, "Backup: %s\n", res.BackupPath)
	}
	return inspection{jsonMode: jsonMode, value: res, text: b.String()}, nil
}
