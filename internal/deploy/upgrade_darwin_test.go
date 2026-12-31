package deploy

import (
	"clatch-gateway/internal/macos"
	"clatch-gateway/internal/policy"
	"testing"
)

func TestInactiveUpgradeRequiresLocalComponentsAndCheckedAnchor(t *testing.T) {
	opts := UpgradeOptions{FromFile: "/staged/cli", TargetPath: "/usr/local/bin/clatch", ConfigExplicit: true}
	off := macos.VerifyReport{MainAnchorChecked: true}
	if !canCheckInactive(opts, policy.DefaultConfigPath, off) {
		t.Fatal("cannot update saved installation")
	}
	for _, report := range []macos.VerifyReport{{}, {MainAnchorChecked: true, MainAnchorAttached: true}, {MainAnchorChecked: true, AnchorRuleCount: 1}} {
		if canCheckInactive(opts, policy.DefaultConfigPath, report) {
			t.Fatal(report)
		}
	}
	if canCheckInactive(opts, "/custom/config.json", off) {
		t.Fatal("custom config")
	}
	opts.FromFile = ""
	if canCheckInactive(opts, policy.DefaultConfigPath, off) {
		t.Fatal("online upgrade")
	}
}
