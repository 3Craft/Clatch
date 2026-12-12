//go:build darwin

package macos

import (
	"net/netip"
	"strings"

	"clatch-gateway/internal/system"
)

const pfctlPath = "/sbin/pfctl"

func pfctl(stdin string, args ...string) (string, error) {
	out, err := system.CommandStdout(stdin, pfctlPath, args...)
	return string(out), err
}

func CheckPFSyntax(rules string) error     { _, err := pfctl(rules, "-n", "-f", "-"); return err }
func CheckPFFileSyntax(path string) error  { _, err := pfctl("", "-n", "-f", path); return err }
func LoadMainPF(mainConf string) error     { _, err := pfctl("", "-f", mainConf); return err }
func FlushAnchor(anchor string) error      { _, err := pfctl("", "-a", anchor, "-F", "all"); return err }
func LoadAnchor(anchor, file string) error { _, err := pfctl("", "-a", anchor, "-f", file); return err }
func ReplaceTable(anchor, table, file string) error {
	_, err := pfctl("", "-a", anchor, "-t", table, "-T", "replace", "-f", file)
	return err
}

func PFEnabled() (bool, error) {
	out, err := pfctl("", "-s", "info")
	if err != nil {
		return false, err
	}
	return parsePFEnabled(out)
}

func EnablePF() (string, error) {
	// macOS can print the reference token on stderr along with PF warnings.
	out, err := system.Command("", pfctlPath, "-E")
	if err != nil {
		return "", err
	}
	return parseEnablePFToken(string(out)), nil
}

func DisablePFToken(token string) error {
	if token = strings.TrimSpace(token); token == "" {
		return nil
	}
	_, err := pfctl("", "-X", token)
	return err
}

func ShowTable(anchor, table string) ([]netip.Prefix, error) {
	out, err := pfctl("", "-a", anchor, "-t", table, "-T", "show")
	if err != nil {
		return nil, err
	}
	return parsePFTableEntries(out)
}

func HasMainAnchor(anchor string) (bool, error) {
	out, err := pfctl("", "-sr")
	if err != nil {
		return false, err
	}
	return parseMainAnchorAttached(out, anchor), nil
}

func ShowAnchorRules(anchor string) ([]string, error) {
	out, err := pfctl("", "-a", anchor, "-sr")
	if err != nil {
		return nil, err
	}
	return parseAnchorRules(out), nil
}

func ShowLabelStats(anchor string) (map[string]LabelCounter, error) {
	out, err := pfctl("", "-a", anchor, "-sl")
	if err != nil {
		return nil, err
	}
	return ParseLabelStats(out), nil
}
