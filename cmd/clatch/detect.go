package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/openwrt"
	"clatch-gateway/internal/policy"
)

type targetMode string

const (
	modeLinux   targetMode = "linux"
	modeOpenWrt targetMode = "openwrt"
)

type resolvedTarget struct {
	Mode targetMode
	Path string
}

// resolveGatewayTarget picks between the single-arm Linux gateway config and the
// routed-WAN gateway config automatically by inspecting /etc/clatch/config.json
// (falling back to legacy /etc/clatch/openwrt.json if present).
func resolveGatewayTarget(configPath string, configExplicit bool, openwrtPath string) (resolvedTarget, error) {
	if openwrtPath != "" && configExplicit {
		return resolvedTarget{}, usageError("use either --config or --openwrt, not both")
	}
	if openwrtPath != "" {
		return resolvedTarget{Mode: modeOpenWrt, Path: openwrtPath}, nil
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
	if pathExists(openwrt.LegacyConfigPath) {
		return resolvedTarget{Mode: modeOpenWrt, Path: openwrt.LegacyConfigPath}, nil
	}
	return resolvedTarget{Mode: modeLinux, Path: policy.DefaultConfigPath}, nil
}

// detectConfigFileMode inspects a JSON config file to distinguish OpenWrt
// configs (which declare "uplinks" or "lan_devices") from Linux gateway configs.
func detectConfigFileMode(path string) targetMode {
	raw, err := os.ReadFile(path)
	if err == nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) == nil {
			_, hasUplinks := fields["uplinks"]
			_, hasLANDevices := fields["lan_devices"]
			_, hasIface := fields["interface"]
			_, hasApproved := fields["approved_policy"]
			if (hasUplinks || hasLANDevices) && !hasIface && !hasApproved {
				return modeOpenWrt
			}
			if hasIface || hasApproved {
				return modeLinux
			}
		}
	}
	if filepath.Base(path) == "openwrt.json" {
		return modeOpenWrt
	}
	return modeLinux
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
