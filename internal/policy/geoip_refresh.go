package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/system"
	xproxy "golang.org/x/net/proxy"
)

const (
	// DefaultGeoIPMinPrefixBits rejects poisoned supernets broader than /7 (e.g. /1../6).
	DefaultGeoIPMinPrefixBits = 7
	// DefaultGeoIPCNMinPrefixes guards against truncated or empty CN datasets.
	DefaultGeoIPCNMinPrefixes = 1000
	// DefaultGeoIPMaxChurnPercent rejects sudden >35% churn against the previous snapshot unless --force is set.
	DefaultGeoIPMaxChurnPercent = 35
	// MaxGeoIPDownloadBytes caps remote geoip.dat downloads at 32 MiB.
	MaxGeoIPDownloadBytes = 32 << 20
	// MaxGeoIPPolicyPrefixes guards against exhausting the kernel eBPF LPM trie capacity.
	MaxGeoIPPolicyPrefixes = 65536
)

// GeoIPSourcePreset describes a well-known upstream HTTPS geoip.dat release with paired SHA-256 verification.
type GeoIPSourcePreset struct {
	Name      string
	URL       string
	SHA256URL string
}

// BuiltinGeoIPSources lists trusted upstream HTTPS presets for `clatch whitelist refresh --source`.
var BuiltinGeoIPSources = map[string]GeoIPSourcePreset{
	"v2fly": {
		Name:      "v2fly",
		URL:       "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
		SHA256URL: "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat.sha256sum",
	},
	"loyalsoldier": {
		Name:      "loyalsoldier",
		URL:       "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
		SHA256URL: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum",
	},
}

// GeoIPRefreshState tracks the exact prefixes managed by the last GeoIP refresh alongside policy.json
// so subsequent refreshes replace stale GeoIP entries while preserving all custom/node/LAN entries.
type GeoIPRefreshState struct {
	Schema    int      `json:"schema"`
	Source    string   `json:"source"`
	Codes     []string `json:"codes"`
	SHA256    string   `json:"sha256"`
	UpdatedAt string   `json:"updated_at"`
	Networks  []string `json:"networks"`
}

// GeoIPRefreshRequest configures a controlled GeoIP whitelist refresh.
type GeoIPRefreshRequest struct {
	ConfigPath      string
	GeoIPPath       string   // Local geoip.dat path
	SourcePreset    string   // Built-in HTTPS preset ("v2fly" or "loyalsoldier")
	URL             string   // Explicit HTTPS URL to geoip.dat
	SHA256          string   // Expected hex SHA-256 digest (optional for local; required for raw URL without SHA256URL)
	SHA256URL       string   // Optional HTTPS URL to a .sha256sum file
	ProxyURL        string   // Optional http/https/socks5 proxy URL for remote downloads
	SaveGeoIP       string   // Optional local path to cache the verified downloaded geoip.dat
	Codes           []string // GeoIP country/group codes (default ["CN"])
	MinPrefixes     int      // Guardrail: minimum extracted prefixes (0 uses default: 1000 when CN is requested, else 1)
	MinPrefixBits   int      // Guardrail: narrowest allowed prefix mask length (0 uses default 7, rejecting /0../6)
	MaxChurnPercent int      // Guardrail: max symmetric churn % vs previous snapshot (0 uses default 35; <0 disables)
	Force           bool     // Override churn guardrail when operator has reviewed the diff
	Apply           bool     // Persist changes and live-reload guard (false = dry-run preview)
	HTTPClient      *http.Client
}

// GeoIPGuardrailReport summarizes every safety check evaluated before applying a refresh.
type GeoIPGuardrailReport struct {
	Passed          bool     `json:"passed"`
	MinPrefixes     int      `json:"min_prefixes"`
	MinPrefixBits   int      `json:"min_prefix_bits"`
	MaxChurnPercent int      `json:"max_churn_percent"`
	ChurnPercent    float64  `json:"churn_percent"`
	ForceOverride   bool     `json:"force_override,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Violations      []string `json:"violations,omitempty"`
}

// GeoIPRefreshResult reports the preview or applied outcome of a controlled CN/GeoIP refresh.
type GeoIPRefreshResult struct {
	Action          string               `json:"action"`
	Config          string               `json:"config"`
	Policy          string               `json:"policy"`
	StateFile       string               `json:"state_file"`
	Source          string               `json:"source"`
	Codes           []string             `json:"codes"`
	GeoIPSHA256     string               `json:"geoip_sha256"`
	PreviousSHA256  string               `json:"previous_geoip_sha256,omitempty"`
	SHA256Verified  bool                 `json:"sha256_verified"`
	Applied         bool                 `json:"applied"`
	Unchanged       bool                 `json:"unchanged"`
	PreviousGeoIP   int                  `json:"previous_geoip_networks"`
	NewGeoIP        int                  `json:"new_geoip_networks"`
	PreservedCustom int                  `json:"preserved_custom_networks"`
	TotalNetworks   int                  `json:"total_networks"`
	GeoIPAdded      int                  `json:"geoip_added_count"`
	GeoIPRemoved    int                  `json:"geoip_removed_count"`
	PolicyAdded     []string             `json:"added,omitempty"`
	PolicyRemoved   []string             `json:"removed,omitempty"`
	Guardrails      GeoIPGuardrailReport `json:"guardrails"`
	SavedGeoIPPath  string               `json:"saved_geoip_path,omitempty"`
	Reload          *ReloadResult        `json:"reload,omitempty"`
}

// GeoIPStatePath returns the sibling state snapshot file path for a policy.json file.
func GeoIPStatePath(policyPath string) string {
	return policyPath + ".geoip-state.json"
}

// RefreshLoadedGeoIP previews or atomically applies a guarded GeoIP refresh for any loaded Clatch config
// (Linux single-arm standalone, OpenWrt routed-WAN, or macOS PF host guard), preserving custom/node/LAN entries.
func RefreshLoadedGeoIP(ctx context.Context, cfg LoadedConfig, req GeoIPRefreshRequest, reloadFn LiveReloadFunc) (GeoIPRefreshResult, error) {
	if req.ConfigPath == "" {
		req.ConfigPath = cfg.Path
	}
	polPath := cfg.PolicyPath()
	if polPath == "" {
		return GeoIPRefreshResult{}, fmt.Errorf("config %s has no editable policy file", cfg.Path)
	}
	var mandatoryLAN []netip.Prefix
	switch cfg.Mode {
	case ModeSingleArm:
		if cfg.Single != nil {
			mandatoryLAN = cfg.Single.LANPrefixes
		}
	case ModeRouted:
		if cfg.Routed != nil {
			if lan, err := cfg.Routed.LANPrefixes(); err == nil {
				mandatoryLAN = lan
			}
		}
	}
	return RefreshPolicyFileGeoIP(ctx, polPath, mandatoryLAN, req, reloadFn)
}

// RefreshPolicyFileGeoIP previews or atomically applies a guarded GeoIP refresh against a schema-1 policy.json.
func RefreshPolicyFileGeoIP(ctx context.Context, policyPath string, mandatoryLAN []netip.Prefix, req GeoIPRefreshRequest, reloadFn LiveReloadFunc) (GeoIPRefreshResult, error) {
	if !req.Apply {
		return runPolicyGeoIPRefresh(ctx, policyPath, mandatoryLAN, req, nil)
	}
	var res GeoIPRefreshResult
	err := system.WithLock(policyPath+".lock", func() error {
		var opErr error
		res, opErr = runPolicyGeoIPRefresh(ctx, policyPath, mandatoryLAN, req, reloadFn)
		return opErr
	})
	return res, err
}

func runPolicyGeoIPRefresh(ctx context.Context, policyPath string, mandatoryLAN []netip.Prefix, req GeoIPRefreshRequest, reloadFn LiveReloadFunc) (GeoIPRefreshResult, error) {
	oldBytes, err := os.ReadFile(policyPath)
	if err != nil {
		return GeoIPRefreshResult{}, err
	}
	source, err := decodeSourceBytes(oldBytes)
	if err != nil {
		return GeoIPRefreshResult{}, err
	}

	codes := normalizeGeoIPCodes(req.Codes)
	rawGeoIP, sourceLabel, shaHex, shaVerified, err := loadGeoIPDataset(ctx, req)
	if err != nil {
		return GeoIPRefreshResult{}, err
	}
	newGeoIP, err := DecodeGeoIPv4(rawGeoIP, codes)
	if err != nil {
		return GeoIPRefreshResult{}, fmt.Errorf("decode GeoIP data (%s): %w", sourceLabel, err)
	}

	statePath := GeoIPStatePath(policyPath)
	oldStateBytes, stateReadErr := os.ReadFile(statePath)
	hasPrevState := stateReadErr == nil
	if stateReadErr != nil && !errors.Is(stateReadErr, os.ErrNotExist) {
		return GeoIPRefreshResult{}, fmt.Errorf("read GeoIP state %s: %w", statePath, stateReadErr)
	}
	var prevState GeoIPRefreshState
	var prevGeoIP []netip.Prefix
	if hasPrevState {
		if err := DecodeStrictJSON(oldStateBytes, &prevState, true); err != nil {
			return GeoIPRefreshResult{}, fmt.Errorf("parse GeoIP state %s: %w", statePath, err)
		}
		if len(prevState.Networks) > 0 {
			prevGeoIP, err = Parse(prevState.Networks)
			if err != nil {
				return GeoIPRefreshResult{}, fmt.Errorf("invalid prefixes in GeoIP state %s: %w", statePath, err)
			}
		}
	}

	// Preserve every entry in policy.json not managed by the previous GeoIP snapshot,
	// plus any mandatory LAN prefixes configured in config.json.
	preserved := subtractExactPrefixes(source.Prefixes, prevGeoIP)
	for _, lan := range mandatoryLAN {
		if lan.Addr().Is4() {
			preserved = append(preserved, lan.Masked())
		}
	}
	if len(preserved) > 0 {
		preserved, err = finalizePrefixes(preserved)
		if err != nil {
			return GeoIPRefreshResult{}, err
		}
	}

	combined := make([]netip.Prefix, 0, len(preserved)+len(newGeoIP))
	combined = append(combined, preserved...)
	combined = append(combined, newGeoIP...)
	nextPrefixes, err := finalizePrefixes(combined)
	if err != nil {
		return GeoIPRefreshResult{}, err
	}

	geoAdded, geoRemoved := diffPrefixes(prevGeoIP, newGeoIP)
	polAdded, polRemoved := diffPrefixes(source.Prefixes, nextPrefixes)

	guardrails := evaluateGeoIPGuardrails(codes, prevGeoIP, newGeoIP, nextPrefixes, len(geoAdded), len(geoRemoved), req)

	res := GeoIPRefreshResult{
		Action:          "refresh",
		Config:          req.ConfigPath,
		Policy:          policyPath,
		StateFile:       statePath,
		Source:          sourceLabel,
		Codes:           codes,
		GeoIPSHA256:     shaHex,
		PreviousSHA256:  prevState.SHA256,
		SHA256Verified:  shaVerified,
		PreviousGeoIP:   len(prevGeoIP),
		NewGeoIP:        len(newGeoIP),
		PreservedCustom: len(preserved),
		TotalNetworks:   len(nextPrefixes),
		GeoIPAdded:      len(geoAdded),
		GeoIPRemoved:    len(geoRemoved),
		PolicyAdded:     polAdded,
		PolicyRemoved:   polRemoved,
		Guardrails:      guardrails,
	}

	if !guardrails.Passed {
		return res, fmt.Errorf("GeoIP refresh blocked by safety guardrails: %s", strings.Join(guardrails.Violations, "; "))
	}

	unchanged := len(polAdded) == 0 && len(polRemoved) == 0 && hasPrevState && prevState.SHA256 == shaHex && slices.Equal(prevState.Codes, codes)
	if unchanged {
		res.Unchanged = true
		return res, nil
	}
	if !req.Apply {
		return res, nil
	}

	mode := os.FileMode(0600)
	if info, statErr := os.Stat(policyPath); statErr == nil {
		mode = info.Mode().Perm()
	}
	now := time.Now().UTC().Format(time.RFC3339)

	newMeta := make(map[string]any, len(source.Metadata)+1)
	for k, v := range source.Metadata {
		newMeta[k] = v
	}
	newMeta["geoip"] = map[string]any{
		"source":          sourceLabel,
		"codes":           codes,
		"sha256":          shaHex,
		"sha256_verified": shaVerified,
		"updated_at":      now,
		"prefix_count":    len(newGeoIP),
		"preserved_count": len(preserved),
	}

	updatedSource := Source{
		Schema:   1,
		Networks: Strings(nextPrefixes),
		Metadata: newMeta,
	}
	newState := GeoIPRefreshState{
		Schema:    1,
		Source:    sourceLabel,
		Codes:     codes,
		SHA256:    shaHex,
		UpdatedAt: now,
		Networks:  Strings(newGeoIP),
	}

	if req.SaveGeoIP != "" {
		if err := system.WriteAtomic(req.SaveGeoIP, rawGeoIP, 0644); err != nil {
			return res, fmt.Errorf("save verified geoip.dat to %s: %w", req.SaveGeoIP, err)
		}
		res.SavedGeoIPPath = req.SaveGeoIP
	}

	restoreFiles := func() error {
		var errs []error
		if err := system.WriteAtomic(policyPath, oldBytes, mode); err != nil {
			errs = append(errs, fmt.Errorf("restore policy.json: %w", err))
		}
		if hasPrevState {
			if err := system.WriteAtomic(statePath, oldStateBytes, 0600); err != nil {
				errs = append(errs, fmt.Errorf("restore GeoIP state: %w", err))
			}
		} else {
			if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove new GeoIP state: %w", err))
			}
		}
		return errors.Join(errs...)
	}

	if err := system.WriteJSONAtomic(policyPath, updatedSource, mode); err != nil {
		return res, fmt.Errorf("write policy %s: %w", policyPath, err)
	}
	if err := system.WriteJSONAtomic(statePath, newState, 0600); err != nil {
		return res, errors.Join(fmt.Errorf("write GeoIP state %s: %w", statePath, err), restoreFiles())
	}

	if reloadFn != nil {
		reloadRes, err := reloadFn(req.ConfigPath)
		if err != nil {
			if rbErr := restoreFiles(); rbErr != nil {
				return res, errors.Join(fmt.Errorf("reload failed: %w", err), rbErr)
			}
			return res, fmt.Errorf("reload failed (policy.json and GeoIP state restored): %w", err)
		}
		res.Reload = &reloadRes
	}
	res.Applied = true
	return res, nil
}

func normalizeGeoIPCodes(codes []string) []string {
	if len(codes) == 0 {
		return []string{"CN"}
	}
	out := make([]string, 0, len(codes))
	for _, c := range codes {
		u := strings.ToUpper(strings.TrimSpace(c))
		if u != "" {
			out = append(out, u)
		}
	}
	if len(out) == 0 {
		return []string{"CN"}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func subtractExactPrefixes(current, managed []netip.Prefix) []netip.Prefix {
	if len(managed) == 0 {
		return slices.Clone(current)
	}
	out := make([]netip.Prefix, 0, len(current))
	j := 0
	for _, p := range current {
		for j < len(managed) && comparePrefix(managed[j], p) < 0 {
			j++
		}
		if j < len(managed) && managed[j] == p {
			j++
			continue
		}
		out = append(out, p)
	}
	return out
}

func evaluateGeoIPGuardrails(codes []string, prevGeoIP, newGeoIP, combined []netip.Prefix, geoAdded, geoRemoved int, req GeoIPRefreshRequest) GeoIPGuardrailReport {
	minPrefixes := req.MinPrefixes
	if minPrefixes <= 0 {
		if slices.Contains(codes, "CN") {
			minPrefixes = DefaultGeoIPCNMinPrefixes
		} else {
			minPrefixes = 1
		}
	}
	minBits := req.MinPrefixBits
	if minBits <= 0 {
		minBits = DefaultGeoIPMinPrefixBits
	}
	maxChurn := req.MaxChurnPercent
	if maxChurn == 0 {
		maxChurn = DefaultGeoIPMaxChurnPercent
	}

	rep := GeoIPGuardrailReport{
		Passed:          true,
		MinPrefixes:     minPrefixes,
		MinPrefixBits:   minBits,
		MaxChurnPercent: maxChurn,
	}

	if len(newGeoIP) < minPrefixes {
		rep.Violations = append(rep.Violations, fmt.Sprintf("extracted %d prefixes (< minimum %d)", len(newGeoIP), minPrefixes))
	}
	if len(combined) > MaxGeoIPPolicyPrefixes {
		rep.Violations = append(rep.Violations, fmt.Sprintf("resulting policy has %d prefixes (> limit %d)", len(combined), MaxGeoIPPolicyPrefixes))
	}
	for _, p := range newGeoIP {
		if p.Addr().Is4() && p.Bits() < minBits {
			rep.Violations = append(rep.Violations, fmt.Sprintf("suspiciously broad IPv4 prefix %s (< /%d minimum mask)", p, minBits))
			break
		}
	}

	if len(prevGeoIP) > 0 && maxChurn > 0 {
		churn, rounded := SymmetricChurnPercent(len(prevGeoIP), geoAdded, geoRemoved)
		rep.ChurnPercent = rounded
		if churn > float64(maxChurn) {
			msg := fmt.Sprintf("GeoIP churn %.1f%% (+%d/-%d vs %d previous) exceeds %d%% threshold", rep.ChurnPercent, geoAdded, geoRemoved, len(prevGeoIP), maxChurn)
			if req.Force {
				rep.ForceOverride = true
				rep.Warnings = append(rep.Warnings, msg+" (overridden with --force)")
			} else {
				rep.Violations = append(rep.Violations, msg+" (inspect diff and re-run with --force to override)")
			}
		}
	}

	rep.Passed = len(rep.Violations) == 0
	return rep
}

// SymmetricChurnPercent computes the unrounded and 1-decimal rounded symmetric churn
// percentage (added + removed) / oldCount * 100. Callers should compare thresholds
// against raw to avoid rounding traps near 0% or integer cutoffs.
func SymmetricChurnPercent(oldCount, added, removed int) (raw, rounded float64) {
	if oldCount <= 0 {
		if added+removed > 0 {
			return 100.0, 100.0
		}
		return 0, 0
	}
	raw = float64(added+removed) * 100.0 / float64(oldCount)
	rounded = math.Round(raw*10) / 10.0
	return raw, rounded
}

func loadGeoIPDataset(ctx context.Context, req GeoIPRefreshRequest) (data []byte, sourceLabel, shaHex string, verified bool, err error) {
	modes := 0
	if req.GeoIPPath != "" {
		modes++
	}
	if req.SourcePreset != "" {
		modes++
	}
	if req.URL != "" {
		modes++
	}
	if modes == 0 {
		return nil, "", "", false, fmt.Errorf("specify --geoip <path>, --source v2fly|loyalsoldier, or --url <https://...>")
	}
	if modes > 1 {
		return nil, "", "", false, fmt.Errorf("pass only one of --geoip, --source, or --url")
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	if expectedSHA != "" && !isValidSHA256Hex(expectedSHA) {
		return nil, "", "", false, fmt.Errorf("invalid --sha256 digest %q (expected 64 hex characters)", req.SHA256)
	}

	if req.GeoIPPath != "" {
		info, err := os.Stat(req.GeoIPPath)
		if err != nil {
			return nil, "", "", false, err
		}
		if info.Size() > MaxGeoIPDownloadBytes {
			return nil, "", "", false, fmt.Errorf("geoip file %s exceeds %d byte limit", req.GeoIPPath, MaxGeoIPDownloadBytes)
		}
		raw, err := os.ReadFile(req.GeoIPPath)
		if err != nil {
			return nil, "", "", false, err
		}
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if expectedSHA != "" {
			if actual != expectedSHA {
				return nil, "", "", false, fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", req.GeoIPPath, actual, expectedSHA)
			}
			verified = true
		}
		absPath, _ := filepath.Abs(req.GeoIPPath)
		if absPath == "" {
			absPath = req.GeoIPPath
		}
		return raw, absPath, actual, verified, nil
	}

	downloadURL := req.URL
	shaURL := req.SHA256URL
	sourceLabel = req.URL
	if req.SourcePreset != "" {
		preset, ok := BuiltinGeoIPSources[strings.ToLower(strings.TrimSpace(req.SourcePreset))]
		if !ok {
			return nil, "", "", false, fmt.Errorf("unknown --source preset %q (expected v2fly or loyalsoldier)", req.SourcePreset)
		}
		downloadURL = preset.URL
		if shaURL == "" && expectedSHA == "" {
			shaURL = preset.SHA256URL
		}
		sourceLabel = "preset:" + preset.Name + " (" + preset.URL + ")"
	}

	if err := requireHTTPSURL(downloadURL); err != nil {
		return nil, "", "", false, fmt.Errorf("invalid geoip URL: %w", err)
	}
	if shaURL != "" {
		if err := requireHTTPSURL(shaURL); err != nil {
			return nil, "", "", false, fmt.Errorf("invalid sha256 URL: %w", err)
		}
	}
	if expectedSHA == "" && shaURL == "" {
		return nil, "", "", false, fmt.Errorf("remote GeoIP download requires SHA-256 verification: pass --sha256, --sha256-url, or use --source v2fly|loyalsoldier")
	}

	client, err := buildGeoIPHTTPClient(req.ProxyURL, req.HTTPClient)
	if err != nil {
		return nil, "", "", false, err
	}

	if expectedSHA == "" && shaURL != "" {
		shaBytes, err := fetchHTTPSBytes(ctx, client, shaURL, 64<<10)
		if err != nil {
			return nil, "", "", false, fmt.Errorf("download SHA-256 checksum from %s: %w", shaURL, err)
		}
		parsed, err := parseSHA256Checksum(string(shaBytes), filepath.Base(downloadURL))
		if err != nil {
			return nil, "", "", false, fmt.Errorf("parse SHA-256 checksum from %s: %w", shaURL, err)
		}
		expectedSHA = parsed
	}

	raw, err := fetchHTTPSBytes(ctx, client, downloadURL, MaxGeoIPDownloadBytes)
	if err != nil {
		return nil, "", "", false, fmt.Errorf("download geoip.dat from %s: %w", downloadURL, err)
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if actual != expectedSHA {
		return nil, "", "", false, fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", downloadURL, actual, expectedSHA)
	}
	return raw, sourceLabel, actual, true, nil
}

func requireHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("URL must use https:// with a valid host (%q)", raw)
	}
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseSHA256Checksum(content, filename string) (string, error) {
	var firstValid string
	for line := range strings.SplitSeq(strings.TrimSpace(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		digest := strings.ToLower(strings.TrimSpace(fields[0]))
		if !isValidSHA256Hex(digest) {
			continue
		}
		if len(fields) == 1 {
			return digest, nil
		}
		target := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(target) == filename || target == "geoip.dat" {
			return digest, nil
		}
		if firstValid == "" {
			firstValid = digest
		}
	}
	if firstValid != "" {
		return firstValid, nil
	}
	return "", fmt.Errorf("no valid 64-char hex SHA-256 digest found")
}

func buildGeoIPHTTPClient(proxyRaw string, base *http.Client) (*http.Client, error) {
	if base != nil {
		return base, nil
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if strings.TrimSpace(proxyRaw) != "" {
		pu, err := url.Parse(strings.TrimSpace(proxyRaw))
		if err != nil || pu.Scheme == "" || pu.Host == "" {
			return nil, fmt.Errorf("invalid --proxy URL %q", proxyRaw)
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https":
			tr.Proxy = http.ProxyURL(pu)
		case "socks5", "socks5h":
			dialer, err := xproxy.FromURL(pu, &net.Dialer{Timeout: 15 * time.Second})
			if err != nil {
				return nil, fmt.Errorf("configure SOCKS5 proxy %q: %w", proxyRaw, err)
			}
			tr.Proxy = nil
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if cd, ok := dialer.(xproxy.ContextDialer); ok {
					return cd.DialContext(ctx, network, addr)
				}
				return dialer.Dial(network, addr)
			}
		default:
			return nil, fmt.Errorf("unsupported --proxy scheme %q (expected http, https, or socks5)", pu.Scheme)
		}
	}
	return &http.Client{Transport: tr, Timeout: 90 * time.Second}, nil
}

func fetchHTTPSBytes(ctx context.Context, client *http.Client, targetURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "clatch-geoip-refresh")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response from %s exceeds %d byte limit", targetURL, limit)
	}
	return data, nil
}
