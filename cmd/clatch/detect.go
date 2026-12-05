package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/policy"
)

type targetMode string

const (
	modeSingleArm targetMode = "single-arm"
	modeRouted    targetMode = "routed"
	modeMacOS     targetMode = "macos"
)

type resolvedTarget struct {
	Mode targetMode
	Path string
}

// resolveGatewayTarget picks between the single-arm gateway config and the
// routed-WAN gateway config automatically by inspecting /etc/clatch/config.json
// (falling back to legacy /etc/clatch/openwrt.json if present).
func resolveGatewayTarget(configPath string, configExplicit bool, routedPath string) (resolvedTarget, error) {
	if routedPath != "" && configExplicit {
		return resolvedTarget{}, usageError("use either --config or --openwrt, not both")
	}
	if routedPath != "" {
		return resolvedTarget{Mode: modeRouted, Path: routedPath}, nil
	}
	if configExplicit {
		return resolvedTarget{Mode: detectConfigFileMode(configPath), Path: configPath}, nil
	}
	if pathExists(policy.DefaultConfigPath) {
		return resolvedTarget{
			Mode: detectConfigFileMode(policy.DefaultConfigPath),
			Path: policy.DefaultConfigPath,
		}, nil
	}
	if pathExists(policy.LegacyRoutedConfigPath) {
		return resolvedTarget{Mode: modeRouted, Path: policy.LegacyRoutedConfigPath}, nil
	}
	return resolvedTarget{Mode: modeSingleArm, Path: policy.DefaultConfigPath}, nil
}

// detectConfigFileMode inspects a JSON config file to distinguish macOS host
// configs ("platform": "macos"), routed-WAN configs ("uplinks" or "lan_devices"),
// and single-arm Linux configs.
func detectConfigFileMode(path string) targetMode {
	raw, err := os.ReadFile(path)
	if err == nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) == nil {
			if rawPlatform, ok := fields["platform"]; ok {
				var platform string
				if json.Unmarshal(rawPlatform, &platform) == nil && platform == "macos" {
					return modeMacOS
				}
			}
			_, hasUplinks := fields["uplinks"]
			_, hasLANDevices := fields["lan_devices"]
			_, hasIface := fields["interface"]
			_, hasApproved := fields["approved_policy"]
			if (hasUplinks || hasLANDevices) && !hasIface && !hasApproved {
				return modeRouted
			}
			if hasIface || hasApproved {
				return modeSingleArm
			}
		}
	}
	if filepath.Base(path) == "openwrt.json" {
		return modeRouted
	}
	if filepath.Base(path) == "macos.json" {
		return modeMacOS
	}
	return modeSingleArm
}

// extractConfigFlag scans raw args (before "--") for an explicit --config value.
func extractConfigFlag(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--config" || arg == "-config" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", true
		}
		if strings.HasPrefix(arg, "--config=") {
			return strings.TrimPrefix(arg, "--config="), true
		}
		if strings.HasPrefix(arg, "-config=") {
			return strings.TrimPrefix(arg, "-config="), true
		}
	}
	return "", false
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
