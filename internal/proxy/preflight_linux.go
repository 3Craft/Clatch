//go:build linux

package proxy

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

var execStart = regexp.MustCompile(`\{\s*path=([^\s;]+)\s*;\s*argv\[\]=([^;]*)\s*;`)

// Preflight binds an installation to the service and proxy settings it will use
// and returns the resolved TPROXY port (0 in managed-TUN mode).
func Preflight(config policy.Config, test bool) (uint16, error) {
	contract, err := PreflightContract(config, test)
	return contract.TPROXYPort, err
}

// PreflightContract verifies the systemd unit, executable, environment, and core
// configuration via the registered backend adapter, returning the minimal runtime Contract.
func PreflightContract(config policy.Config, test bool) (Contract, error) {
	backend := config.Proxy
	if backend == nil {
		return Contract{}, fmt.Errorf("standalone proxy backend is required")
	}
	adapter, err := Lookup(backend.Kind)
	if err != nil {
		return Contract{}, err
	}
	if backend.Binary != "" {
		info, err := os.Stat(backend.Binary)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return Contract{}, fmt.Errorf("the configured proxy binary must exist and be executable")
		}
	}
	loadState, err := system.Command("", "systemctl", "show", "--property=LoadState", "--value", backend.Service)
	if err != nil || strings.TrimSpace(string(loadState)) != "loaded" {
		return Contract{}, fmt.Errorf("the configured proxy service must already be loaded")
	}
	command, err := system.Command("", "systemctl", "show", "--property=ExecStart", "--value", backend.Service)
	if err != nil {
		return Contract{}, fmt.Errorf("could not read the configured proxy command: %w", err)
	}
	commands := execStart.FindAllStringSubmatch(string(command), -1)
	if len(commands) != 1 || commands[0][1] == "" {
		return Contract{}, fmt.Errorf("proxy service must define a single executable ExecStart command")
	}
	if backend.Binary != "" && commands[0][1] != backend.Binary {
		return Contract{}, fmt.Errorf("proxy service must execute the configured binary directly")
	}
	args := strings.Fields(commands[0][2])
	if len(args) < 1 || (backend.Binary != "" && args[0] != backend.Binary) {
		return Contract{}, fmt.Errorf("invalid proxy service arguments")
	}
	if err := adapter.ValidateServiceArgs(config, args[1:]); err != nil {
		return Contract{}, err
	}
	if forbidden := adapter.ForbiddenEnvVars(); len(forbidden) > 0 {
		if err := validateForbiddenEnvironment(backend.Service, backend.Kind, forbidden); err != nil {
			return Contract{}, err
		}
	}
	contract, err := adapter.InspectContract(config)
	if err != nil {
		return Contract{}, err
	}
	if !test {
		return contract, nil
	}
	spec, err := adapter.BinaryCheck(config, args[1:])
	if err != nil {
		return Contract{}, err
	}
	if spec.Skip {
		return contract, nil
	}
	version, err := system.Command("", backend.Binary, spec.VersionArgs...)
	if err != nil || (spec.CheckVersion != nil && !spec.CheckVersion(string(version))) {
		return Contract{}, fmt.Errorf("unexpected %s binary version", backend.Kind)
	}
	if len(spec.TestArgs) > 0 {
		if _, err := system.Command("", backend.Binary, spec.TestArgs...); err != nil {
			return Contract{}, fmt.Errorf("%s configuration test failed; inspect the proxy configuration locally: %w", backend.Kind, err)
		}
	}
	return contract, nil
}

func validateForbiddenEnvironment(service, kind string, forbidden []string) error {
	lowerForbidden := make([]string, len(forbidden))
	for i, name := range forbidden {
		lowerForbidden[i] = strings.ToLower(name) + "="
	}
	for _, property := range []string{"Environment", "EnvironmentFiles", "PassEnvironment"} {
		value, err := system.Command("", "systemctl", "show", "--property="+property, "--value", service)
		if err != nil {
			return fmt.Errorf("could not verify the %s service environment: %w", kind, err)
		}
		text := strings.ToLower(strings.TrimSpace(string(value)))
		if property != "Environment" && text != "" {
			return fmt.Errorf("%s service environment can override the approved configuration", kind)
		}
		for _, needle := range lowerForbidden {
			if strings.Contains(text, needle) {
				return fmt.Errorf("%s service environment can override the approved configuration", kind)
			}
		}
	}
	for _, name := range forbidden {
		if _, exists := os.LookupEnv(name); exists {
			return fmt.Errorf("installer environment can override the approved %s configuration", kind)
		}
	}
	return nil
}
