//go:build !linux && !darwin

package main

import (
	"fmt"
	"io"
	"net/netip"
	"runtime"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/policy"
)

func tryRunDiagnostic(_ []string, _, _ io.Writer) (int, bool) {
	return 0, false
}

func runPlatformCommand(args []string, _, _ io.Writer) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	switch args[0] {
	case "whitelist":
		cfgPath, explicit := extractConfigFlag(args[1:])
		target, err := resolveGatewayTarget(cfgPath, explicit, "")
		if err != nil {
			return nil, err
		}
		if target.Mode == modeRouted {
			return runRoutedWhitelist(args[1:])
		}
		if target.Mode == modeMacOS {
			return runMacOSWhitelist(args[1:])
		}
		return nil, unsupportedPlatformError(topicFor(args))
	case "watch":
		return nil, unsupportedPlatformFor("watch", "macOS")
	case "status", "health", "stats", "guard", "install", "uninstall",
		"reload", "policy", "diagnostic", "bpf", "native", "tproxy", "managed-tun":
		return nil, unsupportedPlatformError(topicFor(args))
	default:
		return nil, errUsage
	}
}

func detectHostNetwork() (string, string, string, string) {
	return "", "", "", ""
}

func detectMacOSTUNDevices(_ policy.MacOSConfig) []string {
	return nil
}

func detectDefaultMihomoConfig() string {
	return ""
}

func detectDefaultGeoIPPath() string {
	return ""
}

func explainLiveKernel(_ netip.Addr, _ string) (policy.Verdict, error) {
	return policy.Verdict{}, unsupportedPlatformError("explain --live")
}

func explainRoutedLiveKernel(_ netip.Addr, _ policy.RoutedConfig) (policy.Verdict, error) {
	return policy.Verdict{}, unsupportedPlatformError("explain --live")
}

func explainMacOSLivePF(_ netip.Addr, _ policy.MacOSConfig) (policy.Verdict, error) {
	return policy.Verdict{}, unsupportedPlatformFor("explain --live", "macOS")
}

func applyRoutedLiveReload(_ string) (policy.ReloadResult, error) {
	return policy.ReloadResult{}, unsupportedPlatformFor("whitelist --apply", "Linux")
}

func applyMacOSLiveReload(_ string) (policy.ReloadResult, error) {
	return policy.ReloadResult{}, unsupportedPlatformFor("whitelist --apply", "macOS")
}

func runPFLog(_ []string, _, _ io.Writer) (any, error) {
	return nil, unsupportedPlatformFor("pf log", "macOS")
}

func runHostDoctorChecks(report *doctorReport, _ string) {
	report.add(doctorCheck{
		ID:      "platform.offline",
		Status:  "pass",
		Message: fmt.Sprintf("Running Clatch offline verifier on %s/%s", runtime.GOOS, runtime.GOARCH),
		Hint:    "Kernel/runtime checks (TCX, nftables, bpffs, systemd) run on Linux targets.",
	})
}

func checkDoctorProfile(path string) []doctorCheck {
	raw := deploy.CheckInstallProfileSchema(path)
	out := make([]doctorCheck, 0, len(raw))
	for _, c := range raw {
		out = append(out, doctorCheck{ID: c.ID, Status: c.Status, Message: c.Message, Hint: c.Hint})
	}
	return out
}
