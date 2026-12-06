//go:build linux

package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

var execStart = regexp.MustCompile(`\{\s*path=([^\s;]+)\s*;\s*argv\[\]=([^;]*)\s*;`)

// Preflight binds an installation to the service and proxy settings it will use.
func Preflight(config policy.Config, test bool) (uint16, error) {
	backend := config.Proxy
	info, err := os.Stat(backend.Binary)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return 0, fmt.Errorf("the configured proxy binary must exist and be executable")
	}
	loadState, err := system.Command("", "systemctl", "show", "--property=LoadState", "--value", backend.Service)
	if err != nil || strings.TrimSpace(string(loadState)) != "loaded" {
		return 0, fmt.Errorf("the configured proxy service must already be loaded")
	}
	command, err := system.Command("", "systemctl", "show", "--property=ExecStart", "--value", backend.Service)
	if err != nil {
		return 0, fmt.Errorf("could not read the configured proxy command: %w", err)
	}
	commands := execStart.FindAllStringSubmatch(string(command), -1)
	if len(commands) != 1 || commands[0][1] != backend.Binary {
		return 0, fmt.Errorf("proxy service must execute the configured binary directly")
	}
	args := strings.Fields(commands[0][2])
	if len(args) < 2 || args[0] != backend.Binary {
		return 0, fmt.Errorf("invalid proxy service arguments")
	}
	if backend.Kind == "mihomo" {
		return preflightMihomo(config, args[1:], test)
	}
	return preflightCore(backend, args[1:], test)
}

func preflightMihomo(config policy.Config, args []string, test bool) (uint16, error) {
	data, err := ReadMihomo(config)
	if err != nil {
		return 0, err
	}
	values, err := commandValues(args, "-f", "-d")
	if err != nil || values["-f"] != config.Proxy.Config {
		return 0, fmt.Errorf("mihomo service must specify the approved configuration file")
	}
	directory := values["-d"]
	if directory != "" && (!filepath.IsAbs(directory) || filepath.Clean(directory) != directory) {
		return 0, fmt.Errorf("mihomo data directory must be canonical and absolute")
	}
	if test {
		version, err := system.Command("", config.Proxy.Binary, "-v")
		if err != nil || !strings.HasPrefix(strings.ToLower(string(version)), "mihomo ") {
			return 0, fmt.Errorf("unexpected mihomo binary version")
		}
		args := []string{"-t", "-f", config.Proxy.Config}
		if directory != "" {
			args = append(args, "-d", directory)
		}
		if _, err := system.Command("", config.Proxy.Binary, args...); err != nil {
			return 0, fmt.Errorf("mihomo configuration test failed; inspect the proxy configuration locally: %w", err)
		}
	}
	return data.TPROXYPort, nil
}

func preflightCore(backend *policy.Proxy, args []string, test bool) (uint16, error) {
	if args[0] != "run" {
		return 0, fmt.Errorf("standalone core service must use the run command")
	}
	values, err := commandValues(args[1:], "-c", "-config")
	config := values["-c"]
	if config == "" {
		config = values["-config"]
	}
	if err != nil || len(values) != 1 || config != backend.Config {
		return 0, fmt.Errorf("standalone core service must load the approved configuration file")
	}
	if backend.Kind == "xray-core" {
		if err := validateXrayEnvironment(backend.Service); err != nil {
			return 0, err
		}
	}
	port, err := inspectCoreConfig(backend)
	if err != nil || !test {
		return port, err
	}
	version, err := system.Command("", backend.Binary, "version")
	if err != nil || backend.Kind == "xray-core" && !strings.HasPrefix(string(version), "Xray ") ||
		backend.Kind == "v2ray-core" && (!strings.HasPrefix(string(version), "V2Ray ") || !strings.Contains(string(version), "V2Fly")) {
		return 0, fmt.Errorf("unexpected standalone core binary version")
	}
	testArgs := []string{"test", "-config", backend.Config}
	if backend.Kind == "xray-core" {
		testArgs = []string{"run", "-test", "-config", backend.Config}
	}
	if _, err := system.Command("", backend.Binary, testArgs...); err != nil {
		return 0, fmt.Errorf("standalone core configuration test failed; inspect the proxy configuration locally: %w", err)
	}
	return port, nil
}

func validateXrayEnvironment(service string) error {
	for _, property := range []string{"Environment", "EnvironmentFiles", "PassEnvironment"} {
		value, err := system.Command("", "systemctl", "show", "--property="+property, "--value", service)
		if err != nil {
			return fmt.Errorf("could not verify the Xray service environment: %w", err)
		}
		text := strings.ToLower(strings.TrimSpace(string(value)))
		if property != "Environment" && text != "" || strings.Contains(text, "xray_location_confdir=") ||
			strings.Contains(text, "xray_location_config=") || strings.Contains(text, "xray.location.confdir=") ||
			strings.Contains(text, "xray.location.config=") {
			return fmt.Errorf("Xray service environment can override the approved configuration")
		}
	}
	for _, name := range []string{"xray.location.confdir", "XRAY_LOCATION_CONFDIR", "xray.location.config", "XRAY_LOCATION_CONFIG"} {
		if _, exists := os.LookupEnv(name); exists {
			return fmt.Errorf("installer environment can override the approved Xray configuration")
		}
	}
	return nil
}
