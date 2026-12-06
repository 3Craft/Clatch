package macos

import (
	"encoding/json"
	"fmt"
	"io"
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
	if err := system.WriteAtomic(stagedTable, []byte(tableContent), 0644); err != nil {
		return fmt.Errorf("write staged PF table: %w", err)
	}

	stagedAnchorContent, err := firewall.RenderMacOSPF(cfg, tuns, stagedTable)
	if err != nil {
		return err
	}
	stagedAnchor := filepath.Join(stageDir, "anchor.conf")
	if err := system.WriteAtomic(stagedAnchor, []byte(stagedAnchorContent), 0644); err != nil {
		return fmt.Errorf("write staged PF anchor: %w", err)
	}
	if err := checkSyntax(stagedAnchor); err != nil {
		return fmt.Errorf("anchor syntax check failed: %w", err)
	}

	if writeMain {
		stagedMainContent := firewall.RenderMacOSMainPF(cfg.Anchor, stagedAnchor)
		stagedMain := filepath.Join(stageDir, "main.conf")
		if err := system.WriteAtomic(stagedMain, []byte(stagedMainContent), 0644); err != nil {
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
	for _, path := range []string{cfg.TableFile, cfg.AnchorFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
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
		mainContent := firewall.RenderMacOSMainPF(cfg.Anchor, cfg.AnchorFile)
		if err := system.WriteAtomic(cfg.MainPF, []byte(mainContent), 0644); err != nil {
			return fmt.Errorf("write main PF wrapper %s: %w", cfg.MainPF, err)
		}
	}
	return nil
}

func classifyStatus(verify VerifyReport, hasPending bool) string {
	switch {
	case !verify.PFEnabled && !verify.MainAnchorAttached:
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
	if err := json.Unmarshal(data, &p); err != nil {
		return PendingInstall{}, false
	}
	return p, true
}

func readTrimmedFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func emitWatchEvent(out io.Writer, ev WatchEvent, asJSON bool) {
	if out == nil {
		return
	}
	if asJSON {
		_ = json.NewEncoder(out).Encode(ev)
		return
	}
	fmt.Fprintf(out, "[%s] %-14s anchor=%s tun=%s networks=%d %s\n",
		ev.Timestamp, ev.Action, ev.Anchor, strings.Join(ev.TUNDevices, ","), ev.DirectNetworks, ev.Detail)
}
