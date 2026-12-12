package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
)

// Only validated, displayable fields cross the local socket. In particular,
// do not forward the raw CLI report, config paths or installation tokens.
type reply struct {
	Status *client.Status    `json:"status,omitempty"`
	List   *client.Whitelist `json:"list,omitempty"`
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
		Verify       *struct {
			PFEnabled        *bool    `json:"pf_enabled"`
			TUNDevices       []string `json:"detected_tun_devices"`
			ExpectedNetworks *int     `json:"expected_networks"`
		} `json:"verify"`
		Pause *struct {
			ExpiresAt string `json:"expires_at"`
		} `json:"pause"`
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
	}
	// An expired lease has state "degraded" and still needs a Resume action.
	if lease := report.Details.Pause; lease != nil {
		out.CanResume, out.ExpiresAt = true, lease.ExpiresAt
	}
	if out.State == "healthy" && (out.Verify == nil || !out.Verify.PFEnabled || out.CanResume) {
		return client.Status{}, errors.New("missing or inconsistent PF health evidence")
	}
	return out, nil
}

func (h *Host) whitelist(ctx context.Context, r request) (client.Whitelist, error) {
	data, err := h.authorized(ctx, r)
	if err != nil {
		return client.Whitelist{}, err
	}
	return decodeWhitelist(data, r.action)
}

func decodeWhitelist(data []byte, action string) (client.Whitelist, error) {
	var result struct {
		Action         string   `json:"action"`
		Networks       []string `json:"networks"`
		Applied        *bool    `json:"applied"`
		AlreadyCovered []string `json:"already_covered"`
		Sources        *struct {
			GeoIPCodes       []string `json:"geoip_codes"`
			GeoIPPreset      string   `json:"geoip_preset"`
			GeoIPSHA256      string   `json:"geoip_sha256"`
			GeoIPStateSHA256 string   `json:"geoip_state_sha256"`
			CustomNetworks   []string `json:"custom_networks"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return client.Whitelist{}, fmt.Errorf("decode clatch whitelist: %w", err)
	}
	if len(result.Networks) == 0 || result.Applied == nil || (result.Action != "" && result.Action != action) {
		return client.Whitelist{}, errors.New("invalid Clatch whitelist report")
	}
	if (action == "show" && *result.Applied) || (action != "show" && !*result.Applied && len(result.AlreadyCovered) == 0) {
		return client.Whitelist{}, errors.New("Clatch did not confirm the whitelist operation")
	}
	// Policy files may contain IPv6 entries. Display them, but only allow
	// editing canonical IPv4 prefixes through the privileged command above.
	for _, entry := range result.Networks {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil || prefix.Bits() == 0 || prefix.Masked() != prefix {
			return client.Whitelist{}, fmt.Errorf("invalid whitelist prefix %q", entry)
		}
	}
	out := client.Whitelist{Networks: result.Networks, Applied: *result.Applied, AlreadyCovered: result.AlreadyCovered}
	if sources := result.Sources; sources != nil {
		if len(sources.GeoIPCodes) == 0 || sources.CustomNetworks == nil || len(sources.CustomNetworks) >= len(result.Networks) {
			return client.Whitelist{}, errors.New("invalid whitelist sources")
		}
		for _, code := range sources.GeoIPCodes {
			if code == "" || strings.ContainsAny(code, "\r\n\t") {
				return client.Whitelist{}, errors.New("invalid GeoIP code")
			}
		}
		// A custom list must be an ordered subset of the validated policy.
		i := 0
		for _, entry := range result.Networks {
			if i < len(sources.CustomNetworks) && sources.CustomNetworks[i] == entry {
				i++
			}
		}
		if i != len(sources.CustomNetworks) {
			return client.Whitelist{}, errors.New("unknown custom network")
		}
		out.Networks, out.GeoIPCodes = sources.CustomNetworks, sources.GeoIPCodes
		switch sources.GeoIPPreset {
		case "v2fly", "loyalsoldier":
			out.GeoIPPreset = sources.GeoIPPreset
		}
		if geoip.ValidSHA256(sources.GeoIPSHA256) {
			out.GeoIPSHA256 = sources.GeoIPSHA256
		}
		if geoip.ValidSHA256(sources.GeoIPStateSHA256) {
			out.GeoIPStateSHA256 = sources.GeoIPStateSHA256
		}
	}
	return out, nil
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
