package macos

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

func stageAndWritePFFiles(cfg policy.MacOSConfig, tuns []string, writeMain bool, checkSyntax func(path string) error) error {
	if checkSyntax == nil {
		return fmt.Errorf("PF syntax checker is required")
	}
	stageDir, err := os.MkdirTemp("", "clatch-pf-stage-*")
	if err != nil {
		return fmt.Errorf("create PF staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	tableContent := firewall.RenderPFTable(cfg.DirectPrefixes())
	stagedTable := filepath.Join(stageDir, "table.conf")
	if err := os.WriteFile(stagedTable, []byte(tableContent), 0644); err != nil {
		return fmt.Errorf("write staged PF table: %w", err)
	}
	stagedAnchorContent, err := firewall.RenderMacOSPF(cfg, tuns, stagedTable)
	if err != nil {
		return err
	}
	stagedAnchor := filepath.Join(stageDir, "anchor.conf")
	if err := os.WriteFile(stagedAnchor, []byte(stagedAnchorContent), 0644); err != nil {
		return fmt.Errorf("write staged PF anchor: %w", err)
	}
	if err := checkSyntax(stagedAnchor); err != nil {
		return fmt.Errorf("anchor syntax check failed: %w", err)
	}
	if writeMain {
		stagedMain := filepath.Join(stageDir, "main.conf")
		if err := os.WriteFile(stagedMain, []byte(firewall.RenderMacOSMainPF(cfg.Anchor, stagedAnchor)), 0644); err != nil {
			return fmt.Errorf("write staged main PF wrapper: %w", err)
		}
		if err := checkSyntax(stagedMain); err != nil {
			return fmt.Errorf("main PF syntax check failed: %w", err)
		}
	}

	anchorContent, err := firewall.RenderMacOSPF(cfg, tuns, cfg.TableFile)
	if err != nil {
		return err
	}
	for _, p := range []string{cfg.TableFile, cfg.AnchorFile} {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			return err
		}
	}
	if err := system.WriteAtomic(cfg.TableFile, []byte(tableContent), 0644); err != nil {
		return fmt.Errorf("write PF table %s: %w", cfg.TableFile, err)
	}
	if err := system.WriteAtomic(cfg.AnchorFile, []byte(anchorContent), 0644); err != nil {
		return fmt.Errorf("write PF anchor %s: %w", cfg.AnchorFile, err)
	}
	if writeMain {
		if err := os.MkdirAll(filepath.Dir(cfg.MainPF), 0755); err != nil {
			return err
		}
		if err := system.WriteAtomic(cfg.MainPF, []byte(firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile)), 0644); err != nil {
			return fmt.Errorf("write main PF wrapper %s: %w", cfg.MainPF, err)
		}
	}
	return nil
}

func noTUNWarning(verified bool) string {
	if !verified {
		return "No active proxy utun detected. PF verification failed. Do not rely on egress protection."
	}
	return "No active proxy utun detected; non-direct traffic is currently blocked (fail-closed)."
}

func classifyStatus(verify VerifyReport, hasPending bool) string {
	switch {
	case !verify.PFEnabled && verify.MainAnchorChecked && !verify.MainAnchorAttached:
		return "inactive"
	case !verify.Passed:
		return "degraded"
	case hasPending:
		return "pending"
	default:
		return "healthy"
	}
}

func readPendingInstall(stateDir string) (PendingInstall, bool) {
	data, err := os.ReadFile(filepath.Join(stateDir, pendingFileName))
	if err != nil {
		return PendingInstall{}, false
	}
	var p PendingInstall
	return p, json.Unmarshal(data, &p) == nil
}

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
