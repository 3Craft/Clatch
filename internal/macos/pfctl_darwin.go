//go:build darwin

package macos

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"clatch-gateway/internal/policy"
)

const pfctlPath = "/sbin/pfctl"

// LabelCounter aggregates PF rule label evaluations, packets, and bytes.
type LabelCounter struct {
	Evaluations uint64 `json:"evaluations"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
}

// CheckPFSyntax validates PF rules syntax using `pfctl -n -f -` without modifying kernel state.
func CheckPFSyntax(rules string) error {
	_, err := runCommandOutput(rules, pfctlPath, "-n", "-f", "-")
	return err
}

// CheckPFFileSyntax validates a PF rules file on disk using `pfctl -n -f <path>`.
func CheckPFFileSyntax(path string) error {
	_, err := runCommandOutput("", pfctlPath, "-n", "-f", path)
	return err
}

// PFEnabled reports whether macOS PF is currently enabled in the kernel.
func PFEnabled() (bool, error) {
	out, err := runCommandOutput("", pfctlPath, "-s", "info")
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Status:") {
			return strings.Contains(trimmed, "Enabled"), nil
		}
	}
	return false, fmt.Errorf("unable to parse PF status from pfctl -s info")
}

// EnablePF acquires a PF enable reference token (`pfctl -E`) and returns the token string.
func EnablePF() (string, error) {
	out, err := runCommandOutput("", pfctlPath, "-E")
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Token") {
			if _, rhs, ok := strings.Cut(trimmed, ":"); ok {
				tok := strings.TrimSpace(rhs)
				if tok != "" {
					return tok, nil
				}
			}
		}
	}
	return "", nil
}

// DisablePFToken releases a previously acquired PF enable reference token (`pfctl -X <token>`).
func DisablePFToken(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	_, err := runCommandOutput("", pfctlPath, "-X", token)
	return err
}

// LoadMainPF loads the main ruleset file into PF (`pfctl -f <path>`).
func LoadMainPF(mainConf string) error {
	_, err := runCommandOutput("", pfctlPath, "-f", mainConf)
	return err
}

// LoadAnchor loads an anchor ruleset file into the named PF anchor (`pfctl -a <anchor> -f <path>`).
func LoadAnchor(anchor, anchorFile string) error {
	_, err := runCommandOutput("", pfctlPath, "-a", anchor, "-f", anchorFile)
	return err
}

// FlushAnchor clears all rules and tables in the named PF anchor (`pfctl -a <anchor> -F all`).
func FlushAnchor(anchor string) error {
	_, err := runCommandOutput("", pfctlPath, "-a", anchor, "-F", "all")
	return err
}

// ReplaceTable atomically replaces the contents of a PF table inside an anchor from tableFile.
func ReplaceTable(anchor, tableName, tableFile string) error {
	_, err := runCommandOutput("", pfctlPath, "-a", anchor, "-t", tableName, "-T", "replace", "-f", tableFile)
	return err
}

// ShowTable reads live IPv4 prefixes currently loaded in a PF anchor table.
func ShowTable(anchor, tableName string) ([]netip.Prefix, error) {
	out, err := runCommandOutput("", pfctlPath, "-a", anchor, "-t", tableName, "-T", "show")
	if err != nil {
		return nil, err
	}
	var raw []string
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		raw = append(raw, trimmed)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return policy.ParseIPv4Entries(raw)
}

// HasMainAnchor checks whether the live main PF ruleset references the given anchor.
func HasMainAnchor(anchor string) (bool, error) {
	out, err := runCommandOutput("", pfctlPath, "-sr")
	if err != nil {
		return false, err
	}
	needle := fmt.Sprintf("anchor %q", anchor)
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.Contains(line, needle) {
			return true, nil
		}
	}
	return false, nil
}

// ShowAnchorRules returns the active rules loaded inside an anchor.
func ShowAnchorRules(anchor string) ([]string, error) {
	out, err := runCommandOutput("", pfctlPath, "-a", anchor, "-sr")
	if err != nil {
		return nil, err
	}
	var rules []string
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			rules = append(rules, trimmed)
		}
	}
	return rules, nil
}

// ShowLabelStats parses `pfctl -a <anchor> -sl` into per-label counters.
func ShowLabelStats(anchor string) (map[string]LabelCounter, error) {
	out, err := runCommandOutput("", pfctlPath, "-a", anchor, "-sl")
	if err != nil {
		return nil, err
	}
	return ParseLabelStats(string(out)), nil
}

// ParseLabelStats parses the textual output of `pfctl -sl`.
func ParseLabelStats(output string) map[string]LabelCounter {
	stats := make(map[string]LabelCounter)
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		label := fields[0]
		evals, err1 := strconv.ParseUint(fields[1], 10, 64)
		pkts, err2 := strconv.ParseUint(fields[2], 10, 64)
		bytesCount, err3 := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		cur := stats[label]
		cur.Evaluations += evals
		cur.Packets += pkts
		cur.Bytes += bytesCount
		stats[label] = cur
	}
	return stats
}
