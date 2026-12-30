package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

// Only a generated temporary filename and validated checksum and snapshot
// arguments can enter the privileged command.
func geoIPCommand(path, digest, stateDigest string) (string, error) {
	if geoip.StagedPreset(path) == "" || !geoip.ValidSHA256(digest) || stateDigest != policy.AbsentGeoIPState && !geoip.ValidSHA256(stateDigest) {
		return "", errors.New("invalid staged GeoIP dataset")
	}
	return fmt.Sprintf(`file=%s
[ -f "$file" ] && [ ! -L "$file" ] || { echo "Missing GeoIP dataset" >&2; exit 1; }
exec "$cli" whitelist refresh --geoip "$file" --geoip-code CN --sha256 %s --expect-geoip-state %s --apply --json`, path, digest, stateDigest), nil
}

func (h *Host) UpdateGeoIP(ctx context.Context, selection client.GeoIPSelection, onApply func()) (client.GeoIPResult, error) {
	var result client.GeoIPResult
	preset := selection.Preset
	first := selection.StateSHA256 == policy.AbsentGeoIPState && preset == "v2fly"
	if !first && !geoip.ValidSHA256(selection.StateSHA256) {
		return result, client.ErrGeoIPChanged
	}
	data, _, digest, err := geoip.Download(ctx, geoip.Source{Preset: preset, HTTPClient: h.httpClient})
	if err != nil {
		return result, err
	}
	// Recheck the grouping after the download. A CN-only refresh replaces
	// every previously managed group, including any newly configured ones.
	list, err := h.List(ctx)
	if err != nil {
		return result, err
	}
	if first {
		if len(list.GeoIPCodes) != 0 || list.GeoIPStateSHA256 != "" {
			return result, client.ErrGeoIPChanged
		}
	} else if len(list.GeoIPCodes) != 1 || list.GeoIPCodes[0] != "CN" || list.UpdatePreset() != preset || list.GeoIPStateSHA256 != selection.StateSHA256 {
		return result, client.ErrGeoIPChanged
	}
	if list.GeoIPSHA256 == digest {
		return result, nil
	}

	path, err := stageGeoIP(preset, data)
	if err != nil {
		return result, err
	}
	defer os.Remove(path)
	onApply()
	report, err := h.authorized(ctx, request{action: "refresh-geoip", geoIPPath: path, sha256: digest, stateSHA256: selection.StateSHA256})
	if err != nil {
		return result, err
	}
	return decodeGeoIP(report, digest)
}

// The CLI rechecks the exact bytes before parsing or reloading PF.
func stageGeoIP(preset string, data []byte) (string, error) {
	if preset != "v2fly" && preset != "loyalsoldier" {
		return "", client.ErrInput
	}
	dir, pattern := filepath.Split(geoip.StagePrefix + preset + "-")
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, err = file.Write(data)
	if err := errors.Join(err, file.Close()); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

func decodeGeoIP(data []byte, digest string) (client.GeoIPResult, error) {
	var r struct {
		Action     string   `json:"action"`
		Codes      []string `json:"codes"`
		SHA256     string   `json:"geoip_sha256"`
		Verified   bool     `json:"sha256_verified"`
		Applied    *bool    `json:"applied"`
		Unchanged  *bool    `json:"unchanged"`
		Added      int      `json:"geoip_added_count"`
		Removed    int      `json:"geoip_removed_count"`
		Guardrails struct {
			Passed bool `json:"passed"`
		} `json:"guardrails"`
		Reload *struct {
			PFApplied bool `json:"pf_applied"`
		} `json:"reload"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return client.GeoIPResult{}, fmt.Errorf("decode clatch whitelist refresh: %w", err)
	}
	if r.Action != "refresh" || len(r.Codes) != 1 || r.Codes[0] != "CN" ||
		!r.Verified || r.SHA256 != digest || !r.Guardrails.Passed ||
		r.Applied == nil || r.Unchanged == nil || *r.Applied == *r.Unchanged ||
		*r.Applied && (r.Reload == nil || !r.Reload.PFApplied) || r.Added < 0 || r.Removed < 0 {
		return client.GeoIPResult{}, errors.New("Clatch did not confirm the GeoIP CN update")
	}
	return client.GeoIPResult{Applied: *r.Applied, Added: r.Added, Removed: r.Removed}, nil
}
