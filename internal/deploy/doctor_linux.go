//go:build linux

package deploy

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
)

func managedArtifactPaths() []string {
	return []string{
		configPath, binaryPath, defaultPolicy, defaultRules, defaultSource, defaultPins,
		defaultSysctl, filepath.Join("/etc/systemd/system", GuardUnit), installState, retainedSysctl,
	}
}

// CheckInstallProfile validates a Clatch install profile and checks host network alignment without mutating state.
func CheckInstallProfile(path string) []ProfileCheck {
	checks := CheckInstallProfileSchema(path)
	if len(checks) == 0 || checks[0].Status != "pass" {
		return checks
	}
	profile, err := ReadInstallProfile(path)
	if err != nil {
		return checks
	}
	var existing []string
	for _, item := range managedArtifactPaths() {
		if _, err := os.Lstat(item); !errors.Is(err, os.ErrNotExist) {
			existing = append(existing, item)
		}
	}
	if len(existing) == 0 {
		checks = append(checks, ProfileCheck{ID: "profile.clean_host", Status: "pass", Message: "No conflicting Clatch installation artifacts found"})
	} else {
		checks = append(checks, ProfileCheck{
			ID: "profile.clean_host", Status: "fail",
			Message: fmt.Sprintf("Existing Clatch artifact(s) found: %s", existing[0]),
			Hint:    "Run `clatch upgrade` to update an installed gateway or `clatch uninstall --yes` to clean leftover artifacts.",
		})
	}
	if profile.Proxy != nil {
		for _, item := range []struct {
			id, label, target, hint string
			optional                bool
		}{
			{"profile.proxy_binary", "Proxy binary", profile.Proxy.Binary, "Install the proxy binary or update proxy.binary in the profile.", profile.Proxy.Kind == "generic"},
			{"profile.proxy_config", "Proxy config", profile.Proxy.Config, "Create the proxy configuration file or update proxy.config in the profile.", profile.Proxy.Kind == "generic"},
			{"profile.policy_source", "Policy source", profile.Proxy.PolicySource, "Generate a starter policy with `clatch init policy --output " + profile.Proxy.PolicySource + "`.", false},
		} {
			if item.optional && item.target == "" {
				checks = append(checks, ProfileCheck{ID: item.id, Status: "pass", Message: fmt.Sprintf("%s omitted (optional for generic backend)", item.label)})
				continue
			}
			if _, err := os.Stat(item.target); err != nil {
				checks = append(checks, ProfileCheck{ID: item.id, Status: "fail", Message: fmt.Sprintf("%s not accessible at %s: %v", item.label, item.target, err), Hint: item.hint})
			} else {
				checks = append(checks, ProfileCheck{ID: item.id, Status: "pass", Message: fmt.Sprintf("%s found at %s", item.label, item.target)})
			}
		}
		probeCfg := policy.Config{Interface: profile.Interface, Proxy: profile.Proxy}
		if contract, err := proxy.InspectContract(probeCfg); err != nil {
			checks = append(checks, ProfileCheck{
				ID: "profile.proxy_contract", Status: "fail", Message: err.Error(),
				Hint: "Verify the proxy configuration satisfies Clatch's bypass mark (128) and TPROXY/TUN contract.",
			})
		} else {
			detail := fmt.Sprintf("Backend %s (%s) satisfies Clatch contract (bypass_mark=%d", contract.Kind, contract.Mode, contract.BypassMark)
			if contract.TPROXYPort > 0 {
				detail += fmt.Sprintf(", tproxy_port=%d", contract.TPROXYPort)
			}
			if contract.TUNDevice != "" {
				detail += fmt.Sprintf(", tun_device=%s", contract.TUNDevice)
			}
			detail += ")"
			checks = append(checks, ProfileCheck{ID: "profile.proxy_contract", Status: "pass", Message: detail})
		}
	}
	if stack, err := detectNetworkStack(profile); err != nil {
		checks = append(checks, ProfileCheck{
			ID: "profile.network_stack", Status: "fail", Message: err.Error(),
			Hint: fmt.Sprintf("Ensure %s defines one static IPv4 stanza for %s matching %s and gateway %s, or use systemd-networkd.", interfacesPath, profile.Interface, profile.Address, profile.Gateway),
		})
	} else {
		checks = append(checks, ProfileCheck{ID: "profile.network_stack", Status: "pass", Message: "Detected supported network manager: " + stack})
	}
	address := netip.MustParsePrefix(profile.Address)
	cfg := policy.Config{Interface: profile.Interface, Proxy: profile.Proxy}
	if err := verifyInstallNetwork(cfg, address, profile.Gateway); err != nil {
		checks = append(checks, ProfileCheck{
			ID: "profile.live_network", Status: "warn", Message: err.Error(),
			Hint: "Verify the live interface address, default route, and absence of conflicting TC/XDP filters before running `clatch install apply`.",
		})
	} else {
		checks = append(checks, ProfileCheck{ID: "profile.live_network", Status: "pass", Message: fmt.Sprintf("Live interface %s and default route match profile", profile.Interface)})
	}
	return checks
}
