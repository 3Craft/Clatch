//go:build !linux && !darwin

package cli

import (
	"context"
	"io"
	"runtime"

	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

func detectDefaultMihomoConfig() string                       { return "" }
func detectHostNetwork() (string, string, string, string)     { return "", "", "", "" }
func detectMacOSTUNDevices(_ policy.MacOSConfig) []string     { return nil }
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
func runInstall(args []string) (inspection, error) {
	return inspection{jsonMode: wantJSON(args)}, unsupportedPlatformError("install")
}
func runPFLog(_ []string, _, _ io.Writer) (inspection, error) {
	return inspection{}, unsupportedPlatformFor("pf log", "macOS")
}
func runPlatformHealth(_ context.Context, _ policy.LoadedConfig, _ health.Request) (health.Report, error) {
	return health.Report{}, unsupportedPlatformError("health")
}
func doctorRoutedPins(string) []deploy.ProfileCheck { return nil }

func runHostDoctorChecks() []deploy.ProfileCheck {
	if runtime.GOOS == "windows" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		return []deploy.ProfileCheck{{ID: "host.os", Status: "pass", Message: "Windows host guard (WFP). Use clatch windows verify --config FILE to check installed filters."}}
	}
	return []deploy.ProfileCheck{{ID: "host.os", Status: "pass", Message: "Offline verifier mode (" + runtime.GOOS + ")"}}
}
func checkDoctorProfile(path string) []deploy.ProfileCheck {
	return deploy.CheckInstallProfileSchema(path)
}
