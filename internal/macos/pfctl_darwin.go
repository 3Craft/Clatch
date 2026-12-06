//go:build darwin

package macos

import (
	"net/netip"
	"strings"

	"clatch-gateway/internal/system"
)

const pfctlPath = "/sbin/pfctl"

// CheckPFSyntax validates PF rules syntax using `pfctl -n -f -` without modifying kernel state.
func CheckPFSyntax(rules string) error {
	_, err := system.CommandStdout(rules, pfctlPath, "-n", "-f", "-")
	return err
}

// CheckPFFileSyntax validates a PF rules file on disk using `pfctl -n -f <path>`.
func CheckPFFileSyntax(path string) error {
	_, err := system.CommandStdout("", pfctlPath, "-n", "-f", path)
	return err
}

// PFEnabled reports whether macOS PF is currently enabled in the kernel.
func PFEnabled() (bool, error) {
	out, err := system.CommandStdout("", pfctlPath, "-s", "info")
	if err != nil {
		return false, err
	}
	return parsePFEnabled(string(out))
}

// EnablePF acquires a PF enable reference token (`pfctl -E`) and returns the token string.
func EnablePF() (string, error) {
	out, err := system.CommandStdout("", pfctlPath, "-E")
	if err != nil {
		return "", err
	}
	return parseEnablePFToken(string(out)), nil
}

// DisablePFToken releases a previously acquired PF enable reference token (`pfctl -X <token>`).
func DisablePFToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	_, err := system.CommandStdout("", pfctlPath, "-X", token)
	return err
}

// LoadMainPF loads the main ruleset file into PF (`pfctl -f <path>`).
func LoadMainPF(mainConf string) error {
	_, err := system.CommandStdout("", pfctlPath, "-f", mainConf)
	return err
}

// LoadAnchor loads an anchor ruleset file into the named PF anchor (`pfctl -a <anchor> -f <path>`).
func LoadAnchor(anchor, anchorFile string) error {
	_, err := system.CommandStdout("", pfctlPath, "-a", anchor, "-f", anchorFile)
	return err
}

// FlushAnchor clears all rules and tables in the named PF anchor (`pfctl -a <anchor> -F all`).
func FlushAnchor(anchor string) error {
	_, err := system.CommandStdout("", pfctlPath, "-a", anchor, "-F", "all")
	return err
}

// ReplaceTable atomically replaces the contents of a PF table inside an anchor from tableFile.
func ReplaceTable(anchor, tableName, tableFile string) error {
	_, err := system.CommandStdout("", pfctlPath, "-a", anchor, "-t", tableName, "-T", "replace", "-f", tableFile)
	return err
}

// ShowTable reads live IPv4 prefixes currently loaded in a PF anchor table.
func ShowTable(anchor, tableName string) ([]netip.Prefix, error) {
	out, err := system.CommandStdout("", pfctlPath, "-a", anchor, "-t", tableName, "-T", "show")
	if err != nil {
		return nil, err
	}
	return parsePFTableEntries(string(out))
}

// HasMainAnchor checks whether the live main PF ruleset references the given anchor.
func HasMainAnchor(anchor string) (bool, error) {
	out, err := system.CommandStdout("", pfctlPath, "-sr")
	if err != nil {
		return false, err
	}
	return parseMainAnchorAttached(string(out), anchor), nil
}

// ShowAnchorRules returns the active rules loaded inside an anchor.
func ShowAnchorRules(anchor string) ([]string, error) {
	out, err := system.CommandStdout("", pfctlPath, "-a", anchor, "-sr")
	if err != nil {
		return nil, err
	}
	return parseAnchorRules(string(out)), nil
}

// ShowLabelStats parses `pfctl -a <anchor> -sl` into per-label counters.
func ShowLabelStats(anchor string) (map[string]LabelCounter, error) {
	out, err := system.CommandStdout("", pfctlPath, "-a", anchor, "-sl")
	if err != nil {
		return nil, err
	}
	return ParseLabelStats(string(out)), nil
}
