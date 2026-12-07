//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"clatch-gateway/internal/capture"
	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/diagnostic"
	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/native"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

var initLinuxEngine = sync.OnceValue(func() *engine.Engine {
	reg := engine.NewRegistry()
	reg.Register(gateway.SingleArmDriver{
		UninstallFn: func(opts engine.UninstallOptions) (engine.UninstallReport, error) {
			res, err := deploy.Uninstall(deploy.UninstallOptions{
				ConfigPath: opts.ConfigPath, KeepConfig: opts.KeepConfig, Apply: opts.Apply,
				StopCaptureFn: capture.StopActiveSingleArm,
			})
			return engine.UninstallReport{
				Mode: string(policy.ModeSingleArm), GuardMode: "tcx+nftables",
				Config: res.ConfigPath, Applied: res.Applied, KeepConfig: res.KeepConfig,
				Actions: res.Actions, Warnings: res.Warnings,
			}, err
		},
		LocalInfoFn: func(cfg policy.Config) map[string]any {
			if st, err := deploy.LocalStatus(cfg); err == nil {
				return map[string]any{"deployment": st}
			}
			return nil
		},
		Capture: gateway.CaptureHooks{
			Stop:    capture.StopActiveSingleArm,
			Restore: capture.RestoreSingleArm,
		},
	})
	reg.Register(gateway.RoutedDriver{
		Capture: gateway.CaptureHooks{
			Stop:    capture.StopActiveRouted,
			Restore: capture.RestoreRouted,
		},
	})
	return engine.New(reg)
})

func defaultEngine() *engine.Engine                       { return initLinuxEngine() }
func defaultHostMode() policy.Mode                        { return policy.ModeSingleArm }
func detectDefaultMihomoConfig() string                   { return "" }
func detectMacOSTUNDevices(_ policy.MacOSConfig) []string { return nil }

func tryRunDiagnostic(args []string, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: clatch diagnostic ping|traceroute [--config CONFIG] [ARGS...]")
		return true, 2
	}
	kind, rest := args[0], args[1:]
	cfgPath := policy.DefaultConfigPath
	if len(rest) >= 2 && rest[0] == "--config" {
		cfgPath, rest = rest[1], rest[2:]
	}
	code, err := diagnostic.Run(kind, cfgPath, rest)
	if err != nil {
		fmt.Fprintln(stderr, err)
		if code == 0 {
			return true, 1
		}
	}
	return true, code
}

func runPFLog(_ []string, _, _ io.Writer) (inspection, error) {
	return inspection{}, unsupportedPlatformFor("pf log", "macOS")
}

func runPlatformHealth(ctx context.Context, cfg policy.LoadedConfig, req health.Request) (health.Report, error) {
	if req.Marks && cfg.Mode == policy.ModeSingleArm && cfg.Single != nil && cfg.Single.NativeTUN {
		c := *cfg.Single
		req.PrepareTUN = func(_ string) (*health.TUNProbeExpectation, error) {
			snap, err := native.Inspect(c)
			if err != nil {
				return nil, err
			}
			approved, err := c.ReadApproved()
			if err != nil {
				return nil, err
			}
			tunIP := netip.MustParseAddr(native.TUNIPv4)
			return &health.TUNProbeExpectation{
				Egress: c.Interface, Tunnel: snap.Device,
				Gateway: c.LocalPrefixes[0].Addr(), TUNIPv4: tunIP,
				BypassMark: native.TUNBypassMark,
				Direct:     approved.Prefixes,
			}, nil
		}
	}
	return health.Check(ctx, req)
}

func runGuardVerifySingleUplink(fArgs, pos []string) (inspection, error) {
	var fmtOpts formatOptions
	fs := newFlagSet("guard verify")
	fmtOpts.bind(fs)
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}
	info, err := gateway.VerifyRoutedUplink(pos[0], pos[1], pos[2])
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	return inspection{jsonMode: jsonMode, value: info, text: fmt.Sprintf("Guard verification: PASSED (%s/%s prog=%d)\n", pos[1], pos[2], info.ProgramID)}, nil
}

func runLinuxGuardSubcommand(sub string, args []string) (inspection, error) {
	_, pos := splitMixedFlags(args, map[string]bool{"--format": true})
	if sub == "prepare" {
		if len(pos) != 3 {
			return inspection{}, usageError("usage: clatch guard prepare CONFIG NETWORK DEVICE")
		}
		info, err := gateway.PrepareRouted(pos[0], pos[1], pos[2])
		return inspection{jsonMode: true, value: info}, err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return inspection{}, usageError("usage: clatch guard ensure CONFIG [INTERFACE]")
	}
	iface := ""
	if len(pos) == 2 {
		iface = pos[1]
	}
	res, err := gateway.Ensure(pos[0], iface)
	return inspection{jsonMode: true, value: res}, err
}

func runInstall(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch install plan|apply|confirm|rollback|recover ...")
	}
	sub, rest := args[0], args[1:]
	var fmtOpts formatOptions
	var cfgFlag, protoDir string
	fs := newFlagSet("install " + sub)
	fmtOpts.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "config path")
	fs.StringVar(&protoDir, "proto-dir", "/lib/netifd/proto", "OpenWrt netifd proto dir")
	fArgs, pos := splitMixedFlags(rest, map[string]bool{"--format": true, "--config": true, "--proto-dir": true, "--profile": true})
	if err := fs.Parse(fArgs); err != nil {
		return inspection{}, usageError(err.Error())
	}
	jsonMode, err := fmtOpts.resolve()
	if err != nil {
		return inspection{}, err
	}

	// OpenWrt routed-WAN netifd protocol installation when config is routed (or no profile given on OpenWrt).
	targetPath := cfgFlag
	if targetPath == "" && len(pos) > 0 {
		targetPath = pos[0]
	}
	if (sub == "plan" || sub == "apply") && (targetPath == "" || policy.DetectConfigMode(targetPath) == policy.ModeRouted) {
		if targetPath == "" {
			targetPath, _, _ = policy.ResolveConfigPath("", false)
		}
		if policy.DetectConfigMode(targetPath) == policy.ModeRouted {
			res, err := deploy.InstallNetifd(deploy.NetifdInstallOptions{
				ConfigPath: targetPath, ProtoDir: protoDir, DryRun: sub != "apply",
			})
			if err != nil {
				return inspection{jsonMode: jsonMode}, err
			}
			var b strings.Builder
			if res.Applied {
				fmt.Fprintf(&b, "OpenWrt netifd protocols installed (%s)\n", res.ProtoDir)
			} else {
				fmt.Fprintf(&b, "OpenWrt netifd install plan (dry run) [%s]\n", res.ProtoDir)
			}
			fmt.Fprintf(&b, "Config: %s\n", res.Config)
			for _, f := range res.Files {
				fmt.Fprintf(&b, "  - %s\n", f)
			}
			for _, w := range res.Warnings {
				fmt.Fprintf(&b, "Warning: %s\n", w)
			}
			writeNextSteps(&b, res.NextSteps)
			return inspection{jsonMode: jsonMode, value: res, text: b.String()}, nil
		}
	}

	// Linux systemd profile install lifecycle.
	var res any
	switch sub {
	case "plan":
		if len(pos) != 1 {
			return inspection{}, usageError("usage: clatch install plan PROFILE")
		}
		res, err = deploy.Install("plan", pos[0], "")
	case "apply":
		if len(pos) != 2 {
			return inspection{}, usageError("usage: clatch install apply PROFILE BACKUP_DIR")
		}
		res, err = deploy.Install("apply", pos[0], pos[1])
	case "confirm", "rollback", "recover":
		backup := ""
		if len(pos) == 1 {
			backup = pos[0]
		} else if sub == "recover" {
			return inspection{}, usageError("usage: clatch install recover BACKUP_DIR")
		}
		res, err = deploy.Install(sub, "", backup)
	default:
		return inspection{}, usageError(fmt.Sprintf("unknown install subcommand %q", sub))
	}
	if err != nil {
		return inspection{jsonMode: jsonMode}, err
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	return inspection{jsonMode: jsonMode, value: res, text: string(raw) + "\n"}, nil
}

func runNativeWhitelist(o whitelistCLIOpts) (inspection, error) {
	inputs := o.inputs
	if o.file != "" {
		fromFile, err := readCIDRFile(o.file)
		if err != nil {
			return inspection{jsonMode: o.json}, err
		}
		inputs = append(inputs, fromFile...)
	}
	req := gateway.WhitelistRequest{
		Config: o.config, Action: o.action, Inputs: inputs, Apply: o.apply, Replace: o.replace,
		DNS: o.dnsServer, GeoIP: o.geoip, Backup: o.backups, ConfDir: o.confdir, Service: o.service,
	}
	if o.action == "restore" && len(inputs) == 1 && req.Backup == "" {
		req.Backup = inputs[0]
		req.Inputs = nil
	}
	res, err := gateway.Whitelist(req)
	if err != nil {
		return inspection{jsonMode: o.json}, err
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	return inspection{jsonMode: o.json, value: res, text: string(raw) + "\n"}, nil
}

// parseWhitelistArgs is retained for Linux CLI contract tests.
func parseWhitelistArgs(args []string) (gateway.WhitelistRequest, bool, bool, error) {
	o, err := parseUnifiedWhitelistArgs(args)
	if err != nil {
		return gateway.WhitelistRequest{}, false, o.json, err
	}
	return gateway.WhitelistRequest{
		Config: o.config, Action: o.action, Inputs: o.inputs, Apply: o.apply, Replace: o.replace,
		DNS: o.dnsServer, GeoIP: o.geoip, Backup: o.backups, ConfDir: o.confdir, Service: o.service,
	}, o.all, o.json, nil
}

func runLinuxLowLevel(cmd string, args []string) (inspection, error) {
	switch cmd {
	case "policy":
		if len(args) < 3 {
			return inspection{}, usageError("usage: clatch policy stage|commit|rollback CONFIG TX_DIR [SOURCE]")
		}
		src := ""
		if len(args) >= 4 {
			src = args[3]
		}
		msg, err := gateway.PolicyTransaction(args[0], args[1], args[2], src, "")
		return inspection{jsonMode: wantJSON(args), value: map[string]string{"result": msg}, text: msg + "\n"}, err
	case "native":
		return runNativeCmd(args)
	case "tproxy":
		return runTProxyCmd(args)
	case "managed-tun":
		if len(args) < 1 || (args[0] != "start" && args[0] != "stop") {
			return inspection{}, usageError("usage: clatch managed-tun start|stop [CONFIG]")
		}
		if args[0] == "stop" {
			err := capture.StopManagedTUN()
			return inspection{jsonMode: true, value: map[string]bool{"stopped": err == nil}}, err
		}
		if len(args) != 2 {
			return inspection{}, usageError("usage: clatch managed-tun start CONFIG")
		}
		res, err := capture.StartManagedTUN(args[1])
		return inspection{jsonMode: true, value: res}, err
	case "bpf":
		return runBPFCmd(args)
	default:
		return inspection{}, usageError("unknown command " + cmd)
	}
}

func runNativeCmd(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch native inspect|bind|unbind|hook ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "inspect":
		cfg := policy.DefaultConfigPath
		if len(rest) == 1 {
			cfg = rest[0]
		}
		c, err := policy.ReadConfig(cfg)
		if err != nil {
			return inspection{jsonMode: true}, err
		}
		res, err := native.Inspect(c)
		return inspection{jsonMode: true, value: res}, err
	case "bind", "unbind":
		cfg := policy.DefaultConfigPath
		if len(rest) == 1 {
			cfg = rest[0]
		}
		res, err := gateway.NativeBind(cfg, sub == "bind")
		return inspection{jsonMode: true, value: res}, err
	case "hook":
		var cfg, confdir, stage, mode string
		var check bool
		fs := newFlagSet("native hook")
		fs.StringVar(&cfg, "config", policy.DefaultConfigPath, "config")
		fs.StringVar(&confdir, "v2raya-confdir", "", "confdir")
		fs.StringVar(&stage, "stage", "", "stage")
		fs.StringVar(&mode, "transparent-type", "", "mode")
		fs.BoolVar(&check, "check", false, "check")
		if err := fs.Parse(rest); err != nil {
			return inspection{}, usageError(err.Error())
		}
		res, err := gateway.NativeHook(cfg, confdir, stage, mode, check)
		return inspection{jsonMode: true, value: res}, err
	default:
		return inspection{}, usageError("unknown native subcommand " + sub)
	}
}

func runTProxyCmd(args []string) (inspection, error) {
	if len(args) == 0 || (args[0] != "start" && args[0] != "stop") {
		return inspection{}, usageError("usage: clatch tproxy start|stop [CONFIG] [PORT]")
	}
	sub := args[0]
	var fmtOpts formatOptions
	fs := newFlagSet("tproxy")
	fmtOpts.bind(fs)
	fArgs, pos := splitMixedFlags(args[1:], map[string]bool{"--format": true})
	_ = fs.Parse(fArgs)
	jsonMode, _ := fmtOpts.resolve()
	if sub == "stop" {
		if len(pos) == 0 {
			err := capture.StopRoutedTPROXY()
			return inspection{jsonMode: jsonMode, value: map[string]bool{"stopped": err == nil}, text: "Stopped routed TPROXY\n"}, err
		}
		return inspection{}, capture.StopTPROXY()
	}
	if len(pos) != 2 {
		return inspection{}, usageError("usage: clatch tproxy start CONFIG PORT")
	}
	port, err := strconv.ParseUint(pos[1], 10, 16)
	if err != nil {
		return inspection{}, usageError("invalid TPROXY port")
	}
	if policy.DetectConfigMode(pos[0]) == policy.ModeRouted {
		err = capture.StartRoutedTPROXY(pos[0], uint16(port))
		return inspection{jsonMode: jsonMode, value: map[string]any{"config": pos[0], "port": port, "started": err == nil}, text: "Started routed TPROXY\n"}, err
	}
	res, err := capture.StartTPROXY(pos[0], uint16(port))
	return inspection{jsonMode: true, value: res}, err
}

func runBPFCmd(args []string) (inspection, error) {
	if len(args) == 0 {
		return inspection{}, usageError("usage: clatch bpf attach|attach-wan|prepare|verify|verify-wan|replace|detach|dump|update|stats|check|repin ...")
	}
	sub, rest := args[0], args[1:]
	var res any
	var err error
	switch sub {
	case "dump":
		if len(rest) != 1 {
			return inspection{}, usageError("usage: clatch bpf dump PIN_DIR")
		}
		res, err = guard.Dump(rest[0])
	case "stats":
		if len(rest) != 1 {
			return inspection{}, usageError("usage: clatch bpf stats PIN_DIR")
		}
		res, err = guard.Stats(rest[0])
	case "verify":
		if len(rest) != 2 {
			return inspection{}, usageError("usage: clatch bpf verify IFACE PIN_DIR")
		}
		res, err = guard.Verify(rest[0], rest[1])
	case "verify-wan":
		if len(rest) != 2 {
			return inspection{}, usageError("usage: clatch bpf verify-wan IFACE PIN_DIR")
		}
		res, err = guard.VerifyWAN(rest[0], rest[1])
	case "detach":
		if len(rest) != 2 {
			return inspection{}, usageError("usage: clatch bpf detach IFACE PIN_DIR")
		}
		err = guard.Detach(rest[0], rest[1])
		res = map[string]bool{"detached": err == nil}
	case "update":
		if len(rest) != 1 {
			return inspection{}, usageError("usage: clatch bpf update PIN_DIR < policy")
		}
		p, pErr := guard.ParsePolicy(os.Stdin)
		if pErr != nil {
			return inspection{jsonMode: true}, pErr
		}
		err = guard.UpdatePolicy(rest[0], p)
		res = map[string]bool{"updated": err == nil}
	case "attach", "attach-wan", "prepare":
		if len(rest) < 4 {
			return inspection{}, usageError("usage: clatch bpf " + sub + " IFACE OBJ PIN_DIR DIAG_UID [TUN_IFINDEX]")
		}
		p, pErr := guard.ParsePolicy(os.Stdin)
		if pErr != nil {
			return inspection{jsonMode: true}, pErr
		}
		uid, _ := strconv.ParseUint(rest[3], 10, 32)
		var tun uint64
		if len(rest) >= 5 {
			tun, _ = strconv.ParseUint(rest[4], 10, 32)
		}
		s := guard.Settings{DiagnosticUID: uint32(uid), TrustedTUNIfindex: uint32(tun)}
		switch sub {
		case "attach":
			res, err = guard.Attach(rest[0], rest[1], rest[2], p, s)
		case "attach-wan":
			res, err = guard.AttachWAN(rest[0], rest[1], rest[2], p, s)
		default:
			res, err = guard.Prepare(rest[1], rest[2], p, s)
		}
	case "replace":
		if len(rest) != 3 {
			return inspection{}, usageError("usage: clatch bpf replace IFACE OLD_PIN NEW_PIN")
		}
		res, err = guard.Replace(rest[0], rest[1], rest[2])
	case "prune":
		if len(rest) != 3 {
			return inspection{}, usageError("usage: clatch bpf prune IFACE ACTIVE_PIN OLD_PIN")
		}
		res, err = guard.Prune(rest[0], rest[1], rest[2])
	case "detach-wan":
		if len(rest) != 2 {
			return inspection{}, usageError("usage: clatch bpf detach-wan IFACE PIN_DIR")
		}
		err = guard.DetachWAN(rest[0], rest[1])
		res = map[string]bool{"detached": err == nil}
	default:
		return inspection{}, usageError("unknown bpf subcommand " + sub)
	}
	return inspection{jsonMode: true, value: res}, err
}

func detectHostNetwork() (ifaceName, hostCIDR, gatewayAddr, lanCIDR string) {
	out, err := system.Command("", "ip", "-4", "route", "show", "default")
	if err != nil {
		return "", "", "", ""
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" && gatewayAddr == "" {
			gatewayAddr = fields[i+1]
		}
		if fields[i] == "dev" && ifaceName == "" {
			ifaceName = fields[i+1]
		}
	}
	if ifaceName == "" {
		return "", "", gatewayAddr, ""
	}
	if iface, err := net.InterfaceByName(ifaceName); err == nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
					return ifaceName, p.String(), gatewayAddr, p.Masked().String()
				}
			}
		}
	}
	return ifaceName, "", gatewayAddr, ""
}

func parseKernelVersion(release string) (int, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(release), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	for i, r := range minStr {
		if r < '0' || r > '9' {
			minStr = minStr[:i]
			break
		}
	}
	minV, err2 := strconv.Atoi(minStr)
	return maj, minV, err1 == nil && err2 == nil
}

func runHostDoctorChecks() []deploy.ProfileCheck {
	var checks []deploy.ProfileCheck
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		rel := strings.TrimSpace(string(raw))
		maj, minV, ok := parseKernelVersion(rel)
		st := "pass"
		if !ok || maj < 6 || (maj == 6 && minV < 6) {
			st = "fail"
		}
		checks = append(checks, deploy.ProfileCheck{ID: "host.kernel", Status: st, Message: "Linux kernel " + rel})
	}
	for _, tool := range []string{"nft", "ip", "tc", "sysctl"} {
		st, sum := "pass", tool+" available"
		if _, err := exec.LookPath(tool); err != nil {
			st, sum = "fail", tool+" not found in PATH"
		}
		checks = append(checks, deploy.ProfileCheck{ID: "tool." + tool, Status: st, Message: sum})
	}
	return checks
}

func checkDoctorProfile(path string) []deploy.ProfileCheck {
	return deploy.CheckInstallProfile(path)
}

// serviceStatus & statusReport preserve Linux unit test compatibility for inspect_linux_test.go.
type serviceStatus struct {
	Unit   string `json:"unit"`
	Active string `json:"active"`
	Sub    string `json:"substate"`
	kind   string
	result string
}

type statusReport struct {
	Services []serviceStatus `json:"services,omitempty"`
}

func (r statusReport) text() string {
	var b strings.Builder
	for _, s := range r.Services {
		desc := fmt.Sprintf("%s (%s)", s.Active, s.Sub)
		if s.kind == "oneshot" && s.result == "success" && s.Active == "active" && s.Sub == "exited" {
			desc = "startup task completed"
		}
		fmt.Fprintf(&b, "%s %s\n", s.Unit, desc)
	}
	return b.String()
}
