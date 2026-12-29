package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Mode identifies the Clatch deployment topology represented by a configuration file.
type Mode string

const (
	ModeSingleArm Mode = "single-arm"
	ModeRouted    Mode = "routed"
	ModeMacOS     Mode = "macos"
)

// LoadedConfig holds a validated Clatch configuration of any supported topology.
type LoadedConfig struct {
	Mode   Mode
	Path   string
	Single *Config
	Routed *RoutedConfig
	MacOS  *MacOSConfig
}

// DetectConfigMode inspects a JSON config file (falling back to filename heuristics)
// to determine whether it describes a single-arm Linux, routed-WAN, or macOS guard config.
func DetectConfigMode(path string) Mode {
	if data, err := os.ReadFile(path); err == nil {
		var raw map[string]json.RawMessage
		if json.Unmarshal(data, &raw) == nil {
			if pRaw, ok := raw["platform"]; ok {
				var plat string
				if json.Unmarshal(pRaw, &plat) == nil && strings.EqualFold(strings.TrimSpace(plat), "macos") {
					return ModeMacOS
				}
			}
			if _, ok := raw["uplinks"]; ok {
				return ModeRouted
			}
			if _, ok := raw["lan_devices"]; ok {
				return ModeRouted
			}
			if _, ok := raw["interface"]; ok {
				return ModeSingleArm
			}
			if _, ok := raw["policy"]; ok {
				return ModeSingleArm
			}
		}
	}
	if filepath.Base(path) == "openwrt.json" {
		return ModeRouted
	}
	return ModeSingleArm
}

// ResolveConfigPath resolves the active configuration path (honoring legacy openwrt.json
// when using defaults) and detects its mode.
func ResolveConfigPath(explicitPath string, explicit bool) (path string, mode Mode, exists bool) {
	if explicit && explicitPath != "" {
		_, err := os.Stat(explicitPath)
		return explicitPath, DetectConfigMode(explicitPath), err == nil
	}
	if _, err := os.Stat(DefaultConfigPath); err == nil {
		return DefaultConfigPath, DetectConfigMode(DefaultConfigPath), true
	}
	if _, err := os.Stat(LegacyRoutedConfigPath); err == nil {
		return LegacyRoutedConfigPath, ModeRouted, true
	}
	return DefaultConfigPath, ModeSingleArm, false
}

// LoadConfig detects the topology of path and parses/validates the matching configuration struct.
func LoadConfig(path string) (LoadedConfig, error) {
	mode := DetectConfigMode(path)
	switch mode {
	case ModeMacOS:
		cfg, err := ReadMacOSConfig(path)
		if err != nil {
			return LoadedConfig{}, err
		}
		return LoadedConfig{Mode: ModeMacOS, Path: path, MacOS: &cfg}, nil
	case ModeRouted:
		cfg, err := ReadRoutedConfig(path)
		if err != nil {
			return LoadedConfig{}, err
		}
		return LoadedConfig{Mode: ModeRouted, Path: path, Routed: &cfg}, nil
	default:
		cfg, err := ReadConfig(path)
		if err != nil {
			return LoadedConfig{}, err
		}
		return LoadedConfig{Mode: ModeSingleArm, Path: path, Single: &cfg}, nil
	}
}

// GuardMode returns the enforcement architecture identifier for this topology.
func (c LoadedConfig) GuardMode() string {
	if c.Mode == ModeMacOS {
		return "pf-single-layer"
	}
	return "tcx+nftables"
}

// PolicyPath returns the editable/approved policy JSON path for this configuration.
func (c LoadedConfig) PolicyPath() string {
	switch c.Mode {
	case ModeMacOS:
		if c.MacOS != nil {
			return c.MacOS.Policy
		}
	case ModeRouted:
		if c.Routed != nil {
			return c.Routed.Policy
		}
	case ModeSingleArm:
		if c.Single != nil {
			if c.Single.Proxy != nil && c.Single.Proxy.PolicySource != "" {
				return c.Single.Proxy.PolicySource
			}
			return c.Single.ApprovedPolicy
		}
	}
	return ""
}

// ExplainData builds the RuleSet and ExplainOptions for offline/live IP explanation.
func (c LoadedConfig) ExplainData() (RuleSet, ExplainOptions, error) {
	switch c.Mode {
	case ModeMacOS:
		return c.MacOS.PolicyEntries(), ExplainOptions{
			Enforcement: EnforcementMacOSPF,
			BlockLANDNS: c.MacOS.BlockLANDNSEnabled(),
		}, nil
	case ModeRouted:
		return c.Routed.PolicyEntries(), ExplainOptions{
			Enforcement: EnforcementLinuxDualLayer,
		}, nil
	case ModeSingleArm:
		approved, err := c.Single.ReadApproved()
		if err != nil {
			return nil, ExplainOptions{}, err
		}
		return c.Single.Entries(approved), ExplainOptions{
			Enforcement: EnforcementLinuxDualLayer,
		}, nil
	default:
		return nil, ExplainOptions{}, fmt.Errorf("unsupported config mode %q", c.Mode)
	}
}

// DirectPrefixes returns the approved direct prefixes for this configuration.
func (c LoadedConfig) DirectPrefixes() ([]netip.Prefix, error) {
	switch c.Mode {
	case ModeMacOS:
		return c.MacOS.DirectPrefixes(), nil
	case ModeRouted:
		return c.Routed.DirectPrefixes(), nil
	case ModeSingleArm:
		approved, err := c.Single.ReadApproved()
		if err != nil {
			return nil, err
		}
		return approved.Prefixes, nil
	default:
		return nil, fmt.Errorf("unsupported config mode %q", c.Mode)
	}
}

// ManageLoadedWhitelist edits the direct policy.json for any loaded config that owns a schema-1 policy file
// (OpenWrt routed-WAN, macOS PF, or Linux standalone proxy policy_source).
func ManageLoadedWhitelist(cfg LoadedConfig, req DirectWhitelistRequest, reloadFn LiveReloadFunc) (DirectWhitelistResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = cfg.Path
	}
	polPath := cfg.PolicyPath()
	if polPath == "" {
		return DirectWhitelistResult{}, fmt.Errorf("config %s has no editable policy file", cfg.Path)
	}
	req.macOS = cfg.Mode == ModeMacOS
	return ManagePolicyFileWhitelist(req, polPath, reloadFn)
}
