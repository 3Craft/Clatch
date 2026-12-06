package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

func dispatchWhitelist(args []string, nativeFn func([]string) (any, error)) (any, error) {
	cfgPath, explicit := extractConfigFlag(args)
	target, err := resolveGatewayTarget(cfgPath, explicit, "")
	if err != nil {
		return nil, err
	}
	if target.Mode == modeRouted {
		return runRoutedWhitelist(args)
	}
	if target.Mode == modeMacOS {
		return runMacOSWhitelist(args)
	}
	if nativeFn != nil {
		return nativeFn(args)
	}
	return nil, unsupportedPlatformError(topicFor(append([]string{"whitelist"}, args...)))
}

func parseBoolFlag(name, val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, usageError("invalid boolean value %q for --%s", val, name)
	}
}

func readWhitelistImportEntries(path string) ([]string, error) {
	var input io.Reader = os.Stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		input = file
	}
	const maxImport = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(input, maxImport+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImport {
		return nil, fmt.Errorf("whitelist import exceeds 1 MiB")
	}
	var values []string
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		if err := json.Unmarshal(data, &values); err != nil {
			return nil, err
		}
		return values, nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if value := strings.TrimSpace(line); value != "" {
			values = append(values, value)
		}
	}
	return values, scanner.Err()
}
