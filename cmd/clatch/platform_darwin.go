//go:build darwin

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/policy"
)

func tryRunDiagnostic(_ []string, _ io.Writer) (int, bool) {
	return 0, false
}

func runPlatformCommand(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	switch args[0] {
	case "status":
		return runMacOSStatus(args[1:])
	case "guard":
		return runMacOSGuard(args[1:])
	case "install":
		return runMacOSInstall(args[1:])
	case "uninstall":
		return runMacOSUninstall(args[1:])
	case "reload":
		return runMacOSReload(args[1:])
	case "stats":
		return runMacOSStats(args[1:])
	case "health":
		return runMacOSHealth(args[1:])
	case "watch":
		return runMacOSWatch(args[1:])
	case "whitelist":
		cfgPath, explicit := extractConfigFlag(args[1:])
		target, err := resolveGatewayTarget(cfgPath, explicit, "")
		if err != nil {
			return nil, err
		}
		if target.Mode == modeMacOS {
			return runMacOSWhitelist(args[1:])
		}
		if target.Mode == modeRouted {
			return runRoutedWhitelist(args[1:])
		}
		return nil, unsupportedPlatformError(topicFor(args))
	case "policy", "diagnostic", "bpf", "native", "tproxy", "managed-tun":
		return nil, unsupportedPlatformError(topicFor(args))
	default:
		return nil, errUsage
	}
}

func detectHostNetwork() (string, string, string, string) {
	return macos.DetectPrimaryIPv4Network()
}

func detectMacOSTUNDevices(cfg policy.MacOSConfig) []string {
	tuns, err := macos.DetectTUNDevices(cfg)
	if err != nil {
		return nil
	}
	return tuns
}

func detectDefaultMihomoConfig() string {
	return macos.DetectDefaultClashVergeConfig()
}

func detectDefaultGeoIPPath() string {
	return macos.DetectDefaultGeoIPFile()
}

func explainLiveKernel(_ netip.Addr, _ string) (policy.Verdict, error) {
	return policy.Verdict{}, unsupportedPlatformError("explain --live")
}

func explainRoutedLiveKernel(_ netip.Addr, _ policy.RoutedConfig) (policy.Verdict, error) {
	return policy.Verdict{}, unsupportedPlatformError("explain --live")
}

func explainMacOSLivePF(addr netip.Addr, cfg policy.MacOSConfig) (policy.Verdict, error) {
	return macos.ExplainLive(addr, cfg)
}

func applyRoutedLiveReload(_ string) (policy.ReloadResult, error) {
	return policy.ReloadResult{}, unsupportedPlatformError("whitelist --apply")
}

func applyMacOSLiveReload(configPath string) (policy.ReloadResult, error) {
	return macos.Reload(configPath)
}

func runHostDoctorChecks(report *doctorReport, _ string) {
	report.add(doctorCheck{
		ID:      "platform.macos",
		Status:  "pass",
		Message: fmt.Sprintf("Running Clatch on macOS (%s/%s) with PF host guard + offline Linux verifier", runtime.GOOS, runtime.GOARCH),
	})

	if _, err := exec.LookPath("/sbin/pfctl"); err == nil {
		report.add(doctorCheck{
			ID:      "macos.pfctl",
			Status:  "pass",
			Message: "macOS packet filter utility available (/sbin/pfctl)",
		})
	} else {
		report.add(doctorCheck{
			ID:      "macos.pfctl",
			Status:  "fail",
			Message: "Missing /sbin/pfctl",
			Hint:    "PF is required for macOS fail-closed egress protection.",
		})
	}

	if os.Geteuid() == 0 {
		enabled, err := macos.PFEnabled()
		if err != nil {
			report.add(doctorCheck{
				ID:      "macos.pf",
				Status:  "warn",
				Message: fmt.Sprintf("Unable to query PF status: %v", err),
			})
		} else if enabled {
			report.add(doctorCheck{ID: "macos.pf", Status: "pass", Message: "PF kernel filter is enabled"})
		} else {
			report.add(doctorCheck{
				ID:      "macos.pf",
				Status:  "warn",
				Message: "PF kernel filter is currently disabled",
				Hint:    "`sudo clatch install apply` will enable PF via `pfctl -E` with a tracked token.",
			})
		}
	} else {
		report.add(doctorCheck{
			ID:      "privileges.root",
			Status:  "warn",
			Message: fmt.Sprintf("Running as non-root UID %d", os.Geteuid()),
			Hint:    "Config checks, `pf render`, `install plan`, and dry-run whitelist work without root; live PF operations require `sudo`.",
		})
	}

	defaultMatch, _ := policy.Parse(policy.DefaultMacOSTUNMatchCIDRs())
	if tuns, err := macos.ListUTUNInterfaces(defaultMatch); err == nil {
		var matched []string
		for _, t := range tuns {
			if t.Matched {
				matched = append(matched, fmt.Sprintf("%s (%s)", t.Name, strings.Join(t.Addrs, ", ")))
			}
		}
		if len(matched) > 0 {
			report.add(doctorCheck{
				ID:      "macos.tun",
				Status:  "pass",
				Message: fmt.Sprintf("Detected Mihomo/proxy TUN interface(s): %s", strings.Join(matched, ", ")),
			})
		} else {
			report.add(doctorCheck{
				ID:      "macos.tun",
				Status:  "warn",
				Message: "No active utun matched default Mihomo CIDR (198.18.0.0/15)",
				Hint:    "Start Clash Verge / Mihomo TUN mode or set `tun.match_cidrs` / `tun.device` in your macOS config.",
			})
		}
	}

	if vergeCfg := macos.DetectDefaultClashVergeConfig(); vergeCfg != "" {
		report.add(doctorCheck{
			ID:      "macos.proxy_config",
			Status:  "pass",
			Message: fmt.Sprintf("Detected Mihomo / Clash Verge config at %s", vergeCfg),
			Hint:    fmt.Sprintf("Import proxy server IPs with `clatch whitelist import --from-mihomo %q --resolve`.", vergeCfg),
		})
	}
}

func checkDoctorProfile(path string) []doctorCheck {
	raw := deploy.CheckInstallProfileSchema(path)
	out := make([]doctorCheck, 0, len(raw))
	for _, c := range raw {
		out = append(out, doctorCheck{ID: c.ID, Status: c.Status, Message: c.Message, Hint: c.Hint})
	}
	return out
}

func resolveMacOSTarget(configPath string, explicit bool, topic string) (string, error) {
	target, err := resolveGatewayTarget(configPath, explicit, "")
	if err != nil {
		return "", err
	}
	if target.Mode != modeMacOS {
		return "", unsupportedPlatformError(topic)
	}
	return target.Path, nil
}

func runMacOSStatus(args []string) (any, error) {
	var options inspectionOptions
	var strict bool
	flags := options.flags("status")
	flags.BoolVar(&strict, "strict", false, "exit with code 1 unless guard state is healthy")
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "status")
	if err != nil {
		return nil, err
	}
	report, err := macos.Status(cfgPath)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Clatch status: %s\n", strings.ToUpper(report.State))
	fmt.Fprintf(&out, "Mode           %s (%s)\n", report.Mode, report.GuardMode)
	fmt.Fprintf(&out, "Configuration  %s\n", report.Config)
	fmt.Fprintf(&out, "Policy         %s (%d expected / %d live PF entries)\n",
		report.Policy, report.Verify.ExpectedNetworks, report.Verify.LiveTableNetworks)
	fmt.Fprintf(&out, "PF Anchor      %s (pf_enabled=%t, attached=%t, rules=%d, token=%t)\n",
		report.Anchor, report.Verify.PFEnabled, report.Verify.MainAnchorAttached, report.Verify.AnchorRuleCount, report.PFTokenSet)
	fmt.Fprintf(&out, "Proxy TUN      detected=%s anchor=%s\n",
		formatDeviceList(report.Verify.DetectedTUNDevices), formatDeviceList(report.Verify.AnchorTUNDevices))
	if report.Pending != nil {
		fmt.Fprintf(&out, "Pending        rollback armed until %s (pid=%d); confirm with `sudo clatch install confirm --config %s`\n",
			report.Pending.RollbackAt, report.Pending.WatchdogPID, report.Config)
	}
	for _, issue := range report.Verify.Issues {
		fmt.Fprintf(&out, "Issue          %s\n", issue)
	}
	for _, warn := range report.Verify.Warnings {
		fmt.Fprintf(&out, "Warning        %s\n", warn)
	}
	res := inspection{value: report}
	if !options.json {
		res.text = out.String()
	}
	if strict && !report.Healthy {
		return res, fmt.Errorf("macOS PF guard state is %s", report.State)
	}
	return res, nil
}

func runMacOSGuard(args []string) (any, error) {
	if len(args) == 0 || args[0] != "verify" {
		return nil, errUsage
	}
	options, err := readOptions("guard verify", args[1:], true)
	if err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "guard verify")
	if err != nil {
		return nil, err
	}
	report, err := macos.Verify(cfgPath)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	if report.Passed {
		fmt.Fprintln(&out, "Guard verification: PASSED")
	} else {
		fmt.Fprintln(&out, "Guard verification: FAILED")
	}
	fmt.Fprintf(&out, "Mode           %s (%s)\n", report.Mode, report.GuardMode)
	fmt.Fprintf(&out, "Anchor         %s (pf_enabled=%t, attached=%t, rules=%d)\n",
		report.Anchor, report.PFEnabled, report.MainAnchorAttached, report.AnchorRuleCount)
	fmt.Fprintf(&out, "Direct table   %d live / %d expected (matches=%t)\n",
		report.LiveTableNetworks, report.ExpectedNetworks, report.TableMatchesPolicy)
	fmt.Fprintf(&out, "Proxy TUN      detected=%s anchor=%s (matches=%t)\n",
		formatDeviceList(report.DetectedTUNDevices), formatDeviceList(report.AnchorTUNDevices), report.TUNMatches)
	for _, issue := range report.Issues {
		fmt.Fprintf(&out, "Issue          %s\n", issue)
	}
	for _, warn := range report.Warnings {
		fmt.Fprintf(&out, "Warning        %s\n", warn)
	}
	res := inspection{value: report}
	if !options.json {
		res.text = out.String()
	}
	if !report.Passed {
		return res, fmt.Errorf("macOS PF guard verification failed (%d issue(s))", len(report.Issues))
	}
	return res, nil
}

func runMacOSInstall(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	action := args[0]
	rest := args[1:]

	switch action {
	case "plan":
		var options inspectionOptions
		flags := options.flags("install plan")
		flagArgs, positional := splitFlagsAndPositionals(rest, map[string]bool{"config": true, "format": true})
		if err := flags.Parse(flagArgs); err != nil {
			return nil, usageError("%v", err)
		}
		if err := options.resolve(flags, ""); err != nil {
			return nil, err
		}
		if len(positional) > 1 {
			return nil, usageError("unexpected arguments")
		}
		cfgArg := options.config
		explicit := options.explicit
		if len(positional) == 1 {
			cfgArg = positional[0]
			explicit = true
		}
		cfgPath, err := resolveMacOSTarget(cfgArg, explicit, "install plan")
		if err != nil {
			return nil, err
		}
		report, err := macos.InstallPlan(cfgPath)
		if err != nil {
			return nil, err
		}
		var out strings.Builder
		fmt.Fprintln(&out, "Clatch macOS PF install plan")
		fmt.Fprintf(&out, "Mode           %s (%s)\n", report.Mode, report.GuardMode)
		fmt.Fprintf(&out, "Configuration  %s\n", report.Config)
		fmt.Fprintf(&out, "Policy         %s (%d direct networks)\n", report.Policy, report.DirectNetworks)
		fmt.Fprintf(&out, "Anchor         %s\n", report.Anchor)
		fmt.Fprintf(&out, "Proxy TUN      %s\n", formatDeviceList(report.TUNDevices))
		fmt.Fprintf(&out, "PF syntax      valid=%t\n", report.SyntaxValid)
		out.WriteString("\nPlanned actions:\n")
		for _, act := range report.Actions {
			fmt.Fprintf(&out, "  - %s\n", act)
		}
		for _, warn := range report.Warnings {
			fmt.Fprintf(&out, "Warning        %s\n", warn)
		}
		res := inspection{value: report}
		if !options.json {
			res.text = out.String()
		}
		return res, nil

	case "apply":
		var options inspectionOptions
		var trial int
		flags := options.flags("install apply")
		flags.IntVar(&trial, "trial", 600, "seconds before automatic rollback if unconfirmed (0 disables timer)")
		flagArgs, positional := splitFlagsAndPositionals(rest, map[string]bool{"config": true, "format": true, "trial": true})
		if err := flags.Parse(flagArgs); err != nil {
			return nil, usageError("%v", err)
		}
		if err := options.resolve(flags, ""); err != nil {
			return nil, err
		}
		if len(positional) > 1 {
			return nil, usageError("unexpected arguments")
		}
		cfgArg := options.config
		explicit := options.explicit
		if len(positional) == 1 {
			cfgArg = positional[0]
			explicit = true
		}
		cfgPath, err := resolveMacOSTarget(cfgArg, explicit, "install apply")
		if err != nil {
			return nil, err
		}
		report, err := macos.InstallApply(cfgPath, trial)
		if err != nil {
			return nil, err
		}
		var out strings.Builder
		fmt.Fprintln(&out, "Clatch macOS PF guard applied")
		fmt.Fprintf(&out, "Mode           %s (%s)\n", report.Mode, report.GuardMode)
		fmt.Fprintf(&out, "Anchor         %s (%d direct networks)\n", report.Anchor, report.DirectNetworks)
		fmt.Fprintf(&out, "Proxy TUN      %s\n", formatDeviceList(report.TUNDevices))
		if report.PFToken != "" {
			fmt.Fprintf(&out, "PF token       %s\n", report.PFToken)
		}
		if report.TrialSeconds > 0 {
			fmt.Fprintf(&out, "Rollback timer armed (%ds, deadline %s, pid=%d)\n", report.TrialSeconds, report.RollbackAt, report.WatchdogPID)
			fmt.Fprintf(&out, "Confirm        %s\n", report.ConfirmCommand)
		}
		fmt.Fprintf(&out, "Rollback       %s\n", report.RollbackCommand)
		res := inspection{value: report}
		if !options.json {
			res.text = out.String()
		}
		return res, nil

	case "confirm":
		options, err := readOptions("install confirm", rest, true)
		if err != nil {
			return nil, err
		}
		cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "install confirm")
		if err != nil {
			return nil, err
		}
		report, err := macos.InstallConfirm(cfgPath)
		if err != nil {
			return nil, err
		}
		res := inspection{value: report}
		if !options.json {
			res.text = fmt.Sprintf("%s\nAnchor         %s\n", report.Message, report.Anchor)
		}
		return res, nil

	case "rollback":
		options, err := readOptions("install rollback", rest, true)
		if err != nil {
			return nil, err
		}
		cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "install rollback")
		if err != nil {
			return nil, err
		}
		report, err := macos.InstallRollback(cfgPath)
		res := inspection{value: report}
		if !options.json {
			res.text = fmt.Sprintf("%s\nAnchor         %s (flushed=%t, system_pf_restored=%t, token_released=%t)\n",
				report.Message, report.Anchor, report.AnchorFlushed, report.SystemPFRestore, report.TokenReleased)
		}
		return res, err

	case "_watchdog":
		var options inspectionOptions
		var nonce string
		var trial int
		flags := options.flags("install _watchdog")
		flags.StringVar(&nonce, "nonce", "", "pending install nonce")
		flags.IntVar(&trial, "trial", 600, "sleep seconds")
		if err := flags.Parse(rest); err != nil {
			return nil, usageError("%v", err)
		}
		if err := options.resolve(flags, ""); err != nil {
			return nil, err
		}
		return nil, macos.RunWatchdog(options.config, nonce, trial)

	default:
		return nil, errUsage
	}
}

func runMacOSUninstall(args []string) (any, error) {
	var options inspectionOptions
	var keepConfig, yes bool
	flags := options.flags("uninstall")
	flags.BoolVar(&keepConfig, "keep-config", false, "keep /etc/clatch/config.json and policy files")
	flags.BoolVar(&yes, "yes", false, "execute removal (omit for dry-run preview)")
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "uninstall")
	if err != nil {
		return nil, err
	}
	report, err := macos.Uninstall(cfgPath, keepConfig, yes)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	if report.Applied {
		fmt.Fprintln(&out, "Clatch macOS PF guard uninstalled")
	} else {
		fmt.Fprintln(&out, "Clatch macOS PF uninstall preview (dry run)")
	}
	fmt.Fprintf(&out, "Configuration  %s (keep_config=%t)\n", report.ConfigPath, report.KeepConfig)
	for _, act := range report.Actions {
		fmt.Fprintf(&out, "  - %s\n", act)
	}
	for _, warn := range report.Warnings {
		fmt.Fprintf(&out, "Warning        %s\n", warn)
	}
	if !report.Applied {
		fmt.Fprintln(&out, "\nRe-run with `sudo clatch uninstall --yes` to execute removal.")
	}
	res := inspection{value: report}
	if !options.json {
		res.text = out.String()
	}
	return res, nil
}

func runMacOSReload(args []string) (any, error) {
	options, err := readOptions("reload", args, true)
	if err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "reload")
	if err != nil {
		return nil, err
	}
	report, err := macos.Reload(cfgPath)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "macOS PF guard reloaded\nConfiguration  %s\nPolicy         %s (%d direct networks)\nPF Anchor      %s (applied=%t)\nProxy TUN      %s\n",
		report.Config, report.Policy, report.DirectNetworks, report.Anchor, report.PFApplied, formatDeviceList(report.TUNDevices))
	res := inspection{value: report}
	if !options.json {
		res.text = out.String()
	}
	return res, nil
}

func runMacOSStats(args []string) (any, error) {
	options, err := readOptions("stats", args, true)
	if err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "stats")
	if err != nil {
		return nil, err
	}
	report, err := macos.Stats(cfgPath)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "macOS PF guard stats (anchor %s)\n", report.Anchor)
	names := make([]string, 0, len(report.Labels))
	for name := range report.Labels {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		out.WriteString("  (no active rule labels)\n")
	} else {
		for _, name := range names {
			c := report.Labels[name]
			fmt.Fprintf(&out, "  %-18s packets=%-10d bytes=%-12d evaluations=%d\n",
				name, c.Packets, c.Bytes, c.Evaluations)
		}
	}
	res := inspection{value: report}
	if !options.json {
		res.text = out.String()
	}
	return res, nil
}

func runMacOSHealth(args []string) (any, error) {
	var options inspectionOptions
	var directURL, proxyURL string
	var exits []netip.Addr
	flags := options.flags("health")
	flags.StringVar(&directURL, "direct-url", "https://www.baidu.com/", "direct HTTPS probe URL")
	flags.StringVar(&proxyURL, "proxy-url", "https://ip.fm/myip", "proxied exit-IP HTTPS probe URL")
	flags.Func("expected-exit", "approved IPv4 proxy exit address (repeatable)", func(v string) error {
		addr, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil || !addr.Is4() {
			return fmt.Errorf("invalid IPv4 exit address %q", v)
		}
		exits = append(exits, addr)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "health")
	if err != nil {
		return nil, err
	}
	if defaults, dErr := health.ReadDefaults(cfgPath); dErr == nil {
		if len(exits) == 0 {
			exits = defaults.ExpectedExits
		}
		if directURL == "https://www.baidu.com/" && defaults.DirectURL != "" {
			directURL = defaults.DirectURL
		}
		if proxyURL == "https://ip.fm/myip" && defaults.ProxyURL != "" {
			proxyURL = defaults.ProxyURL
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 6 * time.Second}

	type probeResult struct {
		Name   string `json:"name"`
		URL    string `json:"url"`
		Passed bool   `json:"passed"`
		Detail string `json:"detail"`
	}
	var probes []probeResult
	passed := true

	directOK, directDetail := probeHTTP(ctx, client, directURL, nil)
	probes = append(probes, probeResult{Name: "direct_https", URL: directURL, Passed: directOK, Detail: directDetail})
	if !directOK {
		passed = false
	}

	proxyOK, proxyDetail := probeHTTP(ctx, client, proxyURL, exits)
	probes = append(probes, probeResult{Name: "proxy_https", URL: proxyURL, Passed: proxyOK, Detail: proxyDetail})
	if !proxyOK {
		passed = false
	}

	payload := map[string]any{
		"passed": passed,
		"mode":   "macos",
		"config": cfgPath,
		"probes": probes,
	}
	var out strings.Builder
	if passed {
		fmt.Fprintln(&out, "Clatch health: PASSED")
	} else {
		fmt.Fprintln(&out, "Clatch health: FAILED")
	}
	for _, p := range probes {
		tag := "PASS"
		if !p.Passed {
			tag = "FAIL"
		}
		fmt.Fprintf(&out, "  [%s] %-14s %s (%s)\n", tag, p.Name, p.URL, p.Detail)
	}
	res := inspection{value: payload}
	if !options.json {
		res.text = out.String()
	}
	if !passed {
		return res, fmt.Errorf("one or more health probes failed")
	}
	return res, nil
}

func probeHTTP(ctx context.Context, client *http.Client, targetURL string, expectedExits []netip.Addr) (bool, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	trimmed := strings.TrimSpace(string(body))
	if len(expectedExits) > 0 {
		addr, err := netip.ParseAddr(trimmed)
		if err != nil {
			return false, fmt.Sprintf("HTTP %d, non-IP body %q", resp.StatusCode, trimmed)
		}
		for _, want := range expectedExits {
			if want == addr {
				return true, fmt.Sprintf("HTTP %d, exit=%s", resp.StatusCode, addr)
			}
		}
		return false, fmt.Sprintf("HTTP %d, unexpected exit=%s", resp.StatusCode, addr)
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return true, fmt.Sprintf("HTTP %d, exit=%s", resp.StatusCode, addr)
	}
	return true, fmt.Sprintf("HTTP %d", resp.StatusCode)
}

func splitFlagsAndPositionals(args []string, valueFlags map[string]bool) (flagArgs, positionals []string) {
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDoubleDash {
			positionals = append(positionals, arg)
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			name, _, hasEq := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if !hasEq && valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return flagArgs, positionals
}

func formatDeviceList(devs []string) string {
	if len(devs) == 0 {
		return "(none)"
	}
	return strings.Join(devs, ", ")
}

func runMacOSWatch(args []string) (any, error) {
	var options inspectionOptions
	var interval time.Duration
	var once, syncMihomo bool
	var dnsServer string
	flags := options.flags("watch")
	flags.DurationVar(&interval, "interval", 3*time.Second, "reconciliation polling interval")
	flags.BoolVar(&once, "once", false, "run a single verify+heal pass and exit")
	flags.BoolVar(&syncMihomo, "sync-mihomo", false, "watch proxy_config and sync new Mihomo node IPv4s automatically")
	flags.StringVar(&dnsServer, "dns", "", "IPv4 DNS server for resolving Mihomo node domains (e.g. 223.5.5.5)")
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}
	cfgPath, err := resolveMacOSTarget(options.config, options.explicit, "watch")
	if err != nil {
		return nil, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ev, err := macos.Watch(ctx, macos.WatchOptions{
		ConfigPath: cfgPath,
		Interval:   interval,
		Once:       once,
		SyncMihomo: syncMihomo,
		DNSServer:  dnsServer,
		JSON:       options.json,
		Out:        os.Stdout,
	})
	if err != nil {
		return nil, err
	}
	if !once {
		return nil, nil
	}
	res := inspection{value: ev}
	if !options.json {
		res.text = fmt.Sprintf("[%s] %s\nAnchor         %s\nProxy TUN      %s\nDirect table   %d networks\nDetail         %s\n",
			ev.Timestamp, ev.Action, ev.Anchor, formatDeviceList(ev.TUNDevices), ev.DirectNetworks, ev.Detail)
	}
	if ev.Action == "error" {
		return res, fmt.Errorf("%s", ev.Detail)
	}
	return res, nil
}

func runPFLog(args []string) (any, error) {
	var options inspectionOptions
	var iface string
	var limit int
	flags := options.flags("pf log")
	flags.StringVar(&iface, "interface", "pflog0", "pflog interface to capture")
	flags.IntVar(&limit, "limit", 0, "stop after capturing N denied packets (0 = continuous)")
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolveFormat(flags); err != nil {
		return nil, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return nil, macos.StreamPFLog(ctx, iface, limit, os.Stdout, os.Stderr)
}
