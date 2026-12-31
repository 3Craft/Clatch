//go:build darwin

package cli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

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

func runPlatformHealth(ctx context.Context, _ policy.LoadedConfig, req health.Request) (health.Report, error) {
	req.UseSystemDNS = true
	req.Marks = false
	return health.Check(ctx, req)
}

func runInstall(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: " + commandIndex["install"].Usage)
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
	if sub == "migrate-identity" {
		apply := fs.Bool("yes", false, "apply identity migration")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return inspection{}, usageError("usage: " + commandIndex["install migrate-identity"].Usage)
		}
		jsonMode, err := fmtOpts.resolve()
		if err != nil {
			return inspection{}, err
		}
		report, err := macos.MigrateIdentity(*apply)
		if err != nil {
			return inspection{jsonMode: jsonMode}, err
		}
		raw, _ := json.MarshalIndent(report, "", "  ")
		return inspection{jsonMode: jsonMode, value: report, text: string(raw) + "\n"}, nil
	}
	if sub == "enable-watch" || sub == "disable-watch" {
		if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
			return inspection{}, usageError("usage: clatch install " + sub + " [--json]")
		}
		jsonMode, err := fmtOpts.resolve()
		if err != nil {
			return inspection{}, err
		}
		state, err := macos.SetWatchService(sub == "enable-watch")
		if err != nil {
			return inspection{jsonMode: jsonMode}, err
		}
		return inspection{jsonMode: jsonMode, value: map[string]string{"watch_service": state}, text: "Watch service: " + state + "\n"}, nil
	}
	fs.StringVar(&cfgFlag, "config", "", "macOS config path")
	fs.IntVar(&trial, "trial", 600, "rollback trial window in seconds")
	var requireInactive bool
	var pendingUntil, expectedPlan string
	var changes macos.TrialChanges
	switch sub {
	case "apply":
		fs.BoolVar(&requireInactive, "require-inactive", false, "require an inactive guard")
		fs.Func("add-server-ips", "save additional server IPv4 addresses for a guarded trial", func(raw string) error {
			if changes.ServerIPs != nil || raw == "" {
				return fmt.Errorf("expected a single list of server IPv4 addresses")
			}
			changes.ServerIPs = strings.Split(raw, ",")
			return nil
		})
		fs.BoolVar(&changes.Reset, "reset-policy", false, "try a new direct list, restoring the old list on rollback")
		fs.StringVar(&changes.GeoIPPath, "add-geoip-cn", "", "import a verified GeoIP CN dataset for a guarded trial")
		fs.StringVar(&changes.GeoIPSHA256, "geoip-sha256", "", "expected GeoIP SHA-256")
		fs.Func("expect-plan", "require a matching installation plan SHA-256", func(raw string) error {
			if _, err := hex.DecodeString(raw); len(raw) != 64 || err != nil {
				return fmt.Errorf("invalid plan SHA-256")
			}
			expectedPlan = strings.ToLower(raw)
			return nil
		})
	case "confirm", "rollback":
		fs.Func("pending-until", "require a pending trial with this rollback deadline", func(raw string) error {
			if _, err := time.Parse(time.RFC3339, raw); err != nil {
				return err
			}
			pendingUntil = raw
			return nil
		})
	}
	fArgs, pos := splitMixedFlags(rest, map[string]bool{"--format": true, "--config": true, "--trial": true, "--pending-until": true, "--expect-plan": true, "--add-server-ips": true, "--add-geoip-cn": true, "--geoip-sha256": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	if err := changes.Validate(requireInactive, expectedPlan, trial); err != nil {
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
		res, err = macos.InstallApply(cfgPath, trial, requireInactive, expectedPlan, changes)
	case "confirm":
		res, err = macos.InstallConfirm(cfgPath, pendingUntil)
	case "rollback":
		res, err = macos.InstallRollback(cfgPath, pendingUntil)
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

func doctorRoutedPins(string) []deploy.ProfileCheck { return nil }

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
	if list, err := system.ListUTUNInterfaces(nil); err == nil {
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
