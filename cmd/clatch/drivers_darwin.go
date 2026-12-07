//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/policy"
)

var initDarwinEngine = sync.OnceValue(func() *engine.Engine {
	reg := engine.NewRegistry()
	reg.Register(macos.NewDriver())
	return engine.New(reg)
})

func defaultEngine() *engine.Engine                       { return initDarwinEngine() }
func defaultHostMode() policy.Mode                        { return policy.ModeMacOS }
func detectDefaultMihomoConfig() string                   { return macos.DetectDefaultClashVergeConfig() }
func detectHostNetwork() (string, string, string, string) { return macos.DetectPrimaryIPv4Network() }
func detectMacOSTUNDevices(cfg policy.MacOSConfig) []string {
	tuns, _ := macos.DetectTUNDevices(cfg)
	return tuns
}

func tryRunDiagnostic(_ []string, _, _ io.Writer) (bool, int) { return false, 1 }
func runGuardVerifySingleUplink(_, _ []string) (inspection, error) {
	return inspection{}, unsupportedPlatformError("guard verify")
}
func runLinuxGuardSubcommand(sub string, args []string) (inspection, error) {
	return inspection{jsonMode: wantJSON(args)}, unsupportedPlatformError("guard " + sub)
}
func runLinuxLowLevel(cmd string, args []string) (inspection, error) {
	return inspection{jsonMode: wantJSON(args)}, unsupportedPlatformError(cmd)
}
func runNativeWhitelist(o whitelistCLIOpts) (inspection, error) {
	return inspection{jsonMode: o.json}, unsupportedPlatformError("whitelist")
}

func runPlatformHealth(ctx context.Context, _ policy.LoadedConfig, req health.Request) (health.Report, error) {
	req.UseSystemDNS = true
	req.Marks = false
	return health.Check(ctx, req)
}

func runInstall(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch install plan|apply|confirm|rollback [CONFIG] [--trial SECS] [--json]")
	}
	sub, rest := args[0], args[1:]
	if sub == "recover" {
		return inspection{jsonMode: wantJSON(rest)}, unsupportedPlatformError("install recover")
	}
	if sub == "_watchdog" {
		var cfgPath, nonce string
		var trial int
		fs := newFlagSet("install _watchdog")
		fs.StringVar(&cfgPath, "config", policy.DefaultConfigPath, "")
		fs.StringVar(&nonce, "nonce", "", "")
		fs.IntVar(&trial, "trial", 600, "")
		if err := fs.Parse(rest); err != nil {
			return inspection{}, usageError(err.Error())
		}
		return inspection{}, macos.RunWatchdog(cfgPath, nonce, trial)
	}
	var fmtOpts formatOptions
	var cfgFlag string
	var trial int
	fs := newFlagSet("install " + sub)
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "macOS config path")
	fs.IntVar(&trial, "trial", 600, "rollback trial window in seconds")
	fArgs, pos := splitMixedFlags(rest, map[string]bool{"--format": true, "--config": true, "--trial": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	if len(pos) > 1 || (len(pos) == 1 && cfgFlag != "") {
		return inspection{}, usageError("pass a single configuration path via argument or --config")
	}
	cfgPath := policy.DefaultConfigPath
	if cfgFlag != "" {
		cfgPath = cfgFlag
	} else if len(pos) == 1 {
		cfgPath = pos[0]
	}
	if policy.DetectConfigMode(cfgPath) != policy.ModeMacOS {
		return inspection{jsonMode: jsonMode}, unsupportedPlatformError("install " + sub)
	}
	var res any
	switch sub {
	case "plan":
		res, err = macos.InstallPlan(cfgPath)
	case "apply":
		res, err = macos.InstallApply(cfgPath, trial)
	case "confirm":
		res, err = macos.InstallConfirm(cfgPath)
	case "rollback":
		res, err = macos.InstallRollback(cfgPath)
	default:
		return inspection{}, usageError("unknown install subcommand " + sub)
	}
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	return inspection{jsonMode: jsonMode, value: res, text: string(raw) + "\n"}, nil
}

func runPFLog(args []string, stdout, stderr io.Writer) (inspection, error) {
	if wantJSON(args) {
		return inspection{jsonMode: true}, usageError("pf log streams raw tcpdump lines and does not support --json")
	}
	var iface string
	var limit int
	fs := newFlagSet("pf log")
	fs.StringVar(&iface, "interface", "pflog0", "pflog interface")
	fs.IntVar(&limit, "limit", 0, "max lines")
	if err := fs.Parse(args); err != nil {
		return inspection{}, usageError(err.Error())
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return inspection{}, macos.StreamPFLog(ctx, iface, limit, stdout, stderr)
}

func runHostDoctorChecks() []deploy.ProfileCheck {
	checks := []deploy.ProfileCheck{{ID: "host.os", Status: "pass", Message: "macOS host guard (PF)"}}
	if _, err := exec.LookPath("/sbin/pfctl"); err != nil {
		checks = append(checks, deploy.ProfileCheck{ID: "tool.pfctl", Status: "fail", Message: "/sbin/pfctl not found"})
	} else {
		checks = append(checks, deploy.ProfileCheck{ID: "tool.pfctl", Status: "pass", Message: "/sbin/pfctl available"})
	}
	if os.Geteuid() == 0 {
		if enabled, err := macos.PFEnabled(); err == nil {
			checks = append(checks, deploy.ProfileCheck{ID: "pf.status", Status: "pass", Message: fmt.Sprintf("PF enabled=%t", enabled)})
		}
	}
	if p := macos.DetectDefaultClashVergeConfig(); p != "" {
		checks = append(checks, deploy.ProfileCheck{ID: "proxy.mihomo", Status: "pass", Message: "Detected Mihomo config: " + p})
	}
	if list, err := macos.ListUTUNInterfaces(nil); err == nil {
		var names []string
		for _, u := range list {
			names = append(names, u.Name)
		}
		checks = append(checks, deploy.ProfileCheck{ID: "host.utun", Status: "pass", Message: fmt.Sprintf("Active utun interfaces: %s", strings.Join(names, ", "))})
	}
	return checks
}

func checkDoctorProfile(path string) []deploy.ProfileCheck {
	return deploy.CheckInstallProfileSchema(path)
}
