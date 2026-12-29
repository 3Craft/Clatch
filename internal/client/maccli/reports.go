package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"clatch-gateway/internal/client"
)

// Only validated, displayable fields cross the local socket. In particular,
// do not forward the raw CLI report, config paths or installation tokens.
type reply struct {
	Status      *client.Status      `json:"status,omitempty"`
	List        *client.Whitelist   `json:"list,omitempty"`
	Explanation *client.Explanation `json:"explanation,omitempty"`
	Plan        *installPreview     `json:"plan,omitempty"`
}

// These are the fields consumed by the desktop. Ignore new fields, but do
// not silently turn missing booleans into "PF disabled" or "not applied".
type statusReport struct {
	State    string   `json:"state"`
	Summary  *string  `json:"summary"`
	Mode     string   `json:"mode"`
	Issues   []string `json:"issues"`
	Warnings []string `json:"warnings"`
	Details  struct {
		WatchService string `json:"watch_service"`
		PFTokenSet   *bool  `json:"pf_token_set"`
		Verify       *struct {
			PFEnabled          *bool    `json:"pf_enabled"`
			MainAnchorChecked  bool     `json:"main_anchor_checked"`
			MainAnchorAttached *bool    `json:"main_anchor_attached"`
			AnchorRuleCount    *int     `json:"anchor_rule_count"`
			TUNDevices         []string `json:"detected_tun_devices"`
			AnchorTUNDevices   []string `json:"anchor_tun_devices"`
			ExpectedNetworks   *int     `json:"expected_networks"`
		} `json:"verify"`
		Pause *struct {
			ExpiresAt string `json:"expires_at"`
		} `json:"pause"`
		Pending *struct {
			RollbackAt string `json:"rollback_at"`
		} `json:"pending"`
	} `json:"details"`
}

func (h *Host) readStatus(ctx context.Context, r request) (client.Status, error) {
	data, err := h.authorized(ctx, r)
	if err != nil {
		return client.Status{}, err
	}
	if r.action == "pause" {
		var p struct {
			Paused    bool     `json:"paused"`
			ExpiresAt string   `json:"expires_at"`
			Warnings  []string `json:"warnings"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			return client.Status{}, fmt.Errorf("decode clatch pause: %w", err)
		}
		if _, err := time.Parse(time.RFC3339, p.ExpiresAt); !p.Paused || err != nil {
			return client.Status{}, errors.New("Clatch did not confirm the timed pause")
		}
		return client.Status{State: "paused", CanResume: true, ExpiresAt: p.ExpiresAt, Warnings: p.Warnings}, nil
	}

	return decodeStatus(data)
}

func decodeStatus(data []byte) (client.Status, error) {
	var report statusReport
	if err := json.Unmarshal(data, &report); err != nil {
		return client.Status{}, fmt.Errorf("decode clatch status: %w", err)
	}
	if report.Summary == nil || (report.Mode != "" && report.Mode != "macos") {
		return client.Status{}, errors.New("invalid macOS status report")
	}
	switch report.State {
	case "healthy", "degraded", "pending", "inactive", "paused", "unconfigured":
	default:
		return client.Status{}, fmt.Errorf("unsupported Clatch status %q", report.State)
	}
	out := client.Status{
		State: report.State, Summary: *report.Summary,
		Warnings: report.Warnings, Issues: report.Issues,
		CanResume: report.State == "paused",
	}
	switch report.Details.WatchService {
	case "absent", "loaded", "unloaded", "external", "unknown":
		out.WatchService = report.Details.WatchService
	}
	if v := report.Details.Verify; v != nil {
		if v.PFEnabled == nil || v.ExpectedNetworks == nil || *v.ExpectedNetworks < 0 {
			return client.Status{}, errors.New("incomplete PF verification")
		}
		out.Verify = &client.Verification{
			PFEnabled: *v.PFEnabled, ExpectedNetworks: *v.ExpectedNetworks, TUNDevices: v.TUNDevices,
		}
		// An existing anchor can still contain pass rules after being detached.
		if *v.PFEnabled && v.MainAnchorChecked && v.MainAnchorAttached != nil && *v.MainAnchorAttached {
			out.Verify.AllowedTUNs = v.AnchorTUNDevices
		}
	}
	// An expired lease has state "degraded" and still needs a Resume action.
	if lease := report.Details.Pause; lease != nil {
		out.CanResume, out.ExpiresAt = true, lease.ExpiresAt
	}
	// A degraded installation can still own a live rollback timer. Never
	// offer a new install, pause or confirmation while recovery is pending.
	failedTrial := report.Details.Pending != nil && (out.State == "degraded" || out.State == "inactive") && !out.CanResume
	if out.State == "pending" || failedTrial {
		if report.Details.Pending == nil {
			return client.Status{}, errors.New("missing PF trial deadline")
		}
		out.ExpiresAt = report.Details.Pending.RollbackAt
		if _, err := time.Parse(time.RFC3339, out.ExpiresAt); err != nil {
			return client.Status{}, errors.New("invalid PF trial deadline")
		}
	}
	if (out.State == "healthy" || out.State == "pending") && (out.Verify == nil || !out.Verify.PFEnabled || out.CanResume) {
		return client.Status{}, errors.New("missing or inconsistent PF health evidence")
	}
	if failedTrial {
		out.State = "pending"
		out.Verify = nil
	}
	// A failed PF read also leaves main_anchor_attached false. Only offer
	// recovery after a successful inspection, outside a lease or trial.
	v := report.Details.Verify
	if out.State == "degraded" && !out.CanResume && v != nil && *v.PFEnabled &&
		v.MainAnchorChecked && v.MainAnchorAttached != nil && !*v.MainAnchorAttached && report.Details.PFTokenSet != nil {
		if *report.Details.PFTokenSet {
			out.Verify.AnchorDetached = true
		} else if v.AnchorRuleCount != nil && *v.AnchorRuleCount == 0 {
			// PF may already be enabled by macOS before Clatch's first install.
			// Keep the guarded preview and trial in that case.
			out.State = "inactive"
		}
	}
	return out, nil
}

func (h *Host) whitelist(ctx context.Context, r request) (client.Whitelist, error) {
	data, err := h.authorized(ctx, r)
	if err != nil {
		return client.Whitelist{}, err
	}
	receipt, err := decodeWhitelist(data, r.action)
	if err != nil {
		return client.Whitelist{}, err
	}
	// Mutation receipts list all effective networks without source ownership.
	// Only a fresh show report can separate editable rows from managed GeoIP.
	list, listErr := h.List(ctx)
	if !receipt.Applied {
		list.AlreadyCovered = receipt.AlreadyCovered
		return list, listErr
	}
	status, statusErr := h.Status(ctx)
	if err := errors.Join(listErr, statusErr); err != nil {
		return client.Whitelist{Applied: true}, fmt.Errorf("%w: %w", client.ErrAppliedUnverified, err)
	}
	list.Applied, list.Verified = true, &status
	return list, nil
}

func decodeWhitelist(data []byte, action string) (client.Whitelist, error) {
	return client.DecodeWhitelist(data, action)
}

func statusReply(data []byte) (reply, error) {
	status, err := decodeStatus(data)
	if err != nil {
		return reply{}, err
	}
	// The CLI summary can include a free-form pause reason or a config path.
	status.Summary = ""
	return reply{Status: &status}, nil
}

func listReply(data []byte) (reply, error) {
	list, err := decodeWhitelist(data, "show")
	if err != nil {
		return reply{}, err
	}
	return reply{List: &list}, nil
}
