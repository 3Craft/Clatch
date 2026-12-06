//go:build darwin

package macos

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
)

// Verify checks live PF status, anchor attachment, table parity, and TUN alignment.
func Verify(cfgPath string) (VerifyReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return VerifyReport{}, err
	}
	return verifyConfig(cfgPath, cfg)
}

func verifyConfig(cfgPath string, cfg policy.MacOSConfig) (VerifyReport, error) {
	report := VerifyReport{
		Mode:             ModeName,
		GuardMode:        GuardModeName,
		Config:           cfgPath,
		Anchor:           cfg.Anchor,
		ExpectedNetworks: len(cfg.DirectPrefixes()),
	}

	tuns, err := DetectTUNDevices(cfg)
	if err != nil {
		return report, err
	}
	report.DetectedTUNDevices = nonNilStrings(tuns)

	enabled, err := PFEnabled()
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to query PF status: %v", err))
		return report, nil
	}
	report.PFEnabled = enabled
	if !enabled {
		report.Issues = append(report.Issues, "PF is currently disabled in the kernel")
	}

	attached, err := HasMainAnchor(cfg.Anchor)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to inspect main PF ruleset: %v", err))
	} else {
		report.MainAnchorAttached = attached
		if !attached {
			report.Issues = append(report.Issues, fmt.Sprintf("anchor %q is not attached in main PF ruleset", cfg.Anchor))
		}
	}

	rules, err := ShowAnchorRules(cfg.Anchor)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to read anchor %q rules: %v", cfg.Anchor, err))
	} else {
		report.AnchorRuleCount = len(rules)
		if len(rules) == 0 {
			report.Issues = append(report.Issues, fmt.Sprintf("anchor %q has no active rules", cfg.Anchor))
		}
		if hasUnboundTUNStateRule(rules) {
			report.Issues = append(report.Issues, "live PF has a TUN pass rule without interface-bound state; run `sudo clatch reload`")
		}
		report.AnchorTUNDevices = extractAnchorTUNs(rules)
	}

	livePrefixes, err := ShowTable(cfg.Anchor, firewall.PFDirectTable)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("unable to read live PF table <%s>: %v", firewall.PFDirectTable, err))
	} else {
		report.LiveTableNetworks = len(livePrefixes)
		expected := cfg.DirectPrefixes()
		report.TableMatchesPolicy = prefixSlicesEqual(expected, livePrefixes)
		if !report.TableMatchesPolicy {
			report.Issues = append(report.Issues,
				fmt.Sprintf("live PF table <%s> (%d entries) differs from policy.json (%d entries); run `sudo clatch reload`",
					firewall.PFDirectTable, len(livePrefixes), len(expected)))
		}
	}

	report.TUNMatches = slices.Equal(report.DetectedTUNDevices, report.AnchorTUNDevices)
	if !report.TUNMatches {
		report.Issues = append(report.Issues,
			fmt.Sprintf("active proxy utun %v differs from PF anchor utun %v; run `sudo clatch reload`",
				report.DetectedTUNDevices, report.AnchorTUNDevices))
	}
	if len(report.DetectedTUNDevices) == 0 {
		report.Warnings = append(report.Warnings,
			"No active proxy utun detected; non-direct traffic is currently blocked (fail-closed).")
	}

	report.Passed = len(report.Issues) == 0
	return report, nil
}

// Status combines Verify with pending rollback and PF token state without re-reading config twice.
func Status(cfgPath string) (StatusReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return StatusReport{}, err
	}
	verify, err := verifyConfig(cfgPath, cfg)
	if err != nil {
		return StatusReport{}, err
	}
	pending, hasPending := readPendingInstall(cfg.StateDir)
	tokenSet := readTrimmedFile(filepath.Join(cfg.StateDir, tokenFileName)) != ""

	report := StatusReport{
		Healthy:    verify.Passed && !hasPending,
		State:      classifyStatus(verify, hasPending),
		Mode:       ModeName,
		GuardMode:  GuardModeName,
		Config:     cfgPath,
		Policy:     cfg.Policy,
		Anchor:     cfg.Anchor,
		Verify:     verify,
		PFTokenSet: tokenSet,
	}
	if hasPending {
		report.Pending = &pending
	}
	return report, nil
}

// Stats queries per-label PF counters for the Clatch anchor.
func Stats(cfgPath string) (StatsReport, error) {
	cfg, err := policy.ReadMacOSConfig(cfgPath)
	if err != nil {
		return StatsReport{}, err
	}
	labels, err := ShowLabelStats(cfg.Anchor)
	if err != nil {
		return StatsReport{}, err
	}
	counters := make(map[string]uint64, len(labels))
	for name, c := range labels {
		counters[name] = c.Packets
	}
	return StatsReport{
		Mode:      ModeName,
		GuardMode: GuardModeName,
		Anchor:    cfg.Anchor,
		Counters:  counters,
		Labels:    labels,
	}, nil
}

// ExplainLive checks addr against the live PF <clatch_direct4> table and LAN config.
func ExplainLive(addr netip.Addr, cfg policy.MacOSConfig) (policy.Verdict, error) {
	livePrefixes, err := ShowTable(cfg.Anchor, firewall.PFDirectTable)
	if err != nil {
		return policy.Verdict{}, err
	}
	liveEntries := policy.BuildDirectAndLANEntries(livePrefixes, cfg.LANPrefixes(), cfg.AllowLANEnabled())
	return policy.ExplainFor(addr, liveEntries, policy.ExplainOptions{
		Enforcement: policy.EnforcementMacOSPF,
		BlockLANDNS: cfg.BlockLANDNSEnabled(),
	}), nil
}
