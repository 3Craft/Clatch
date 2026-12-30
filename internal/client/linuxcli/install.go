package linuxcli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/deploy"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

const (
	cliPath       = "/usr/local/sbin/clatch"
	installerPath = "/usr/local/libexec/clatch-installer"
	profilePath   = "/root/gateway-profile.json"
	backupPath    = "/root/clatch-install"
	recordPath    = policy.DefaultConfigDir + "/clatch-install.json"
)

// Both gateway commands and desktop updates must recognize the same
// deployment record, including the backup path retained after confirmation.
type installRecord struct {
	Backup string `json:"backup"`
	State  string `json:"state"`
}

func (r installRecord) pending() bool { return r.State == "armed" || r.State == "applied" }

func readInstallRecord(file string) (installRecord, error) {
	var r installRecord
	if policy.ReadJSONFile(file, &r, true) != nil || (!r.pending() && r.State != "confirmed") ||
		!path.IsAbs(r.Backup) || path.Clean(r.Backup) != r.Backup || r.Backup == "/" {
		return installRecord{}, client.ErrReaderQuery
	}
	return r, nil
}

// The preview is single-use. The helper recomputes it after authorization,
// before applying the profile, so edits between dialogs require a new plan.
func (h *Host) Setup(ctx context.Context, step client.Action, input client.InstallInput) (client.InstallResult, error) {
	h.setupMu.Lock()
	defer h.setupMu.Unlock()
	var result client.InstallResult
	if err := ctx.Err(); err != nil {
		return result, err
	}
	preview := h.preview
	h.preview = ""
	var args []string
	switch step {
	case client.PlanInstall:
		args = []string{"plan"}
	case client.StartTrial:
		if !geoip.ValidSHA256(preview) {
			return result, client.ErrInput
		}
		args = []string{"start-trial", preview}
	case client.KeepTrial:
		args = []string{"keep-trial", input.Deadline}
	case client.RollbackTrial:
		args = []string{"rollback-trial", input.Deadline}
	default:
		return result, client.ErrInput
	}
	r, err := h.authorize(ctx, args...)
	if err != nil {
		return result, err
	}
	if r.Install == nil {
		return result, client.ErrReaderQuery
	}
	message := func(zh, en string) string {
		p := h.Preferences()
		if p.Language == "zh" || (p.Language == "system" && p.Chinese) {
			return zh
		}
		return en
	}
	result = *r.Install
	if step == client.PlanInstall {
		if result.Status != nil || result.Summary == "" || !geoip.ValidSHA256(r.Preview) {
			return client.InstallResult{}, client.ErrReaderQuery
		}
		h.preview = r.Preview
		if r.ProxyInactive {
			result.Summary += "\n" + message("代理服务已停止。试用不会启动它，请先启动代理再检查连接。", "The proxy is stopped. Start it before checking connectivity. The trial will leave it stopped.")
		}
		if r.MissingExits {
			result.Summary += "\n" + message("未设置预期出口 IP，检查将跳过代理出口。", "No expected exit IP is configured. The proxy exit check will be skipped.")
		}
		return result, nil
	}
	if result.Status == nil || result.Status.State == "" {
		return result, client.ErrReaderQuery
	}
	if step == client.RollbackTrial && r.Retained {
		result.Status.Warnings = []string{message("已保留应急防护，转发仍然关闭。", "Emergency protection was retained. Forwarding remains disabled.")}
	}
	return result, nil
}

func (run command) initialize(profile deploy.InstallProfile, preview string, checkPath func(string) error) (receipt, error) {
	data, err := run("install", "plan", profilePath)
	if err != nil {
		return receipt{}, err
	}
	var plan struct {
		Interface string   `json:"interface"`
		Backend   string   `json:"backend"`
		Active    *bool    `json:"backend_active"`
		Stack     string   `json:"network_stack"`
		Digest    string   `json:"network_sha256"`
		Files     []string `json:"files"`
		Unchanged bool     `json:"unchanged"`
	}
	if json.Unmarshal(data, &plan) != nil || plan.Unchanged || plan.Interface != profile.Interface ||
		plan.Active == nil || plan.Backend != profile.Proxy.Service || !geoip.ValidSHA256(plan.Digest) ||
		(plan.Stack != "ifupdown" && plan.Stack != "systemd-networkd") ||
		!slices.Contains(plan.Files, policy.DefaultConfigPath) || !slices.Contains(plan.Files, cliPath) ||
		!slices.Contains(plan.Files, recordPath) {
		return receipt{}, client.ErrReaderQuery
	}
	for _, path := range plan.Files {
		if err := checkPath(path); err != nil {
			return receipt{}, err
		}
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		return receipt{}, err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(append(raw, data...)))
	if preview == "" {
		summary := fmt.Sprintf("%s · %s → %s · LAN %s · %s · %s · TCX + nftables · 600 s",
			plan.Interface, profile.Address, profile.Gateway, strings.Join(profile.LAN, ", "), plan.Stack, plan.Backend)
		return receipt{Install: &client.InstallResult{Summary: summary}, Preview: digest, ProxyInactive: !*plan.Active}, nil
	}
	if preview != digest {
		return receipt{}, client.ErrReaderQuery
	}
	return run.changeInstall("applied", "apply", profilePath, backupPath)
}

func (run command) finishTrial(keep bool, expectedDeadline string) (receipt, error) {
	s, err := run.status()
	if err != nil {
		return receipt{}, err
	}
	if s.State != "pending" || s.ExternalTrial || s.CanResume || s.ExpiresAt != expectedDeadline {
		return receipt{}, client.ErrReaderQuery
	}
	if keep {
		deadline, err := time.Parse(time.RFC3339, s.ExpiresAt)
		if err != nil || !deadline.After(time.Now()) || s.Verify == nil {
			return receipt{}, client.ErrReaderQuery
		}
		return run.changeInstall("confirmed", "confirm", backupPath)
	}
	// "recover" performs rollback but rechecks the confirmed state inside
	// the CLI install lock. A concurrent confirmation must never be undone.
	return run.changeInstall("rolled_back", "recover", backupPath)
}

func (run command) changeInstall(expected string, args ...string) (receipt, error) {
	data, err := run(append([]string{"install"}, args...)...)
	if err != nil {
		return receipt{}, err
	}
	var result struct {
		Backup    string `json:"backup"`
		State     string `json:"state"`
		Unchanged bool   `json:"unchanged"`
		Timer     string `json:"rollback_timer"`
		Retained  *bool  `json:"protection_retained"`
	}
	if json.Unmarshal(data, &result) != nil || result.Unchanged || result.Backup != backupPath ||
		result.State != expected || (expected == "applied" && result.Timer == "") {
		return receipt{}, client.ErrReaderQuery
	}
	var status *client.Status
	var retained bool
	if expected == "rolled_back" {
		if result.Retained == nil {
			return receipt{}, client.ErrReaderQuery
		}
		status = &client.Status{State: "unconfigured"}
		retained = *result.Retained
	} else {
		status, err = run.status()
		if err != nil {
			return receipt{}, err
		}
		if (expected == "applied" && (status.State != "pending" || status.ExternalTrial)) ||
			(expected == "confirmed" && status.State != "healthy") {
			return receipt{}, client.ErrReaderQuery
		}
	}
	return receipt{Install: &client.InstallResult{Status: status}, Retained: retained}, nil
}
