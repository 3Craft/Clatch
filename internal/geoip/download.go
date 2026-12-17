// Package geoip downloads and verifies datasets without access to policy files.
package geoip

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
)

const MaxBytes = 32 << 20

// FakeIPPool is the Mihomo / Clash Verge synthetic IPv4 range. Neither an
// imported direct list nor a proxy server address should use it.
var FakeIPPool = netip.MustParsePrefix("198.18.0.0/15")

// preset describes a well-known upstream HTTPS geoip.dat release with paired SHA-256 verification.
type preset struct {
	Name      string
	URL       string
	SHA256URL string
}

// presets lists trusted upstream HTTPS presets for `clatch whitelist refresh --source`.
var presets = map[string]preset{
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

func (p preset) label() string { return "preset:" + p.Name + " (" + p.URL + ")" }

// The CLI records either a source label or the absolute path passed to
// --geoip. Only project known preset names to the read-only client.
func PresetForSource(source string) string {
	for name, p := range presets {
		if source == p.label() || source == p.URL {
			return name
		}
	}
	return StagedPreset(source)
}

const StagePrefix = "/tmp/clatch-geoip-"

// StagedPreset accepts only the exact temporary file pattern used by the menu.
func StagedPreset(path string) string {
	for name := range presets {
		suffix, ok := strings.CutPrefix(path, StagePrefix+name+"-")
		if _, err := strconv.ParseUint(suffix, 10, 32); ok && err == nil {
			return name
		}
	}
	return ""
}

type Source struct {
	Preset, URL, SHA256, SHA256URL, ProxyURL string
	HTTPClient                               *http.Client
}

// Download returns only data verified against a pinned or published checksum.
func Download(ctx context.Context, req Source) (data []byte, sourceLabel, shaHex string, err error) {
	expectedSHA := req.SHA256
	downloadURL := req.URL
	shaURL := req.SHA256URL
	sourceLabel = req.URL
	if req.Preset != "" {
		preset, ok := presets[strings.ToLower(strings.TrimSpace(req.Preset))]
		if !ok {
			return nil, "", "", fmt.Errorf("unknown --source preset %q (expected v2fly or loyalsoldier)", req.Preset)
		}
		downloadURL = preset.URL
		if shaURL == "" && expectedSHA == "" {
			shaURL = preset.SHA256URL
		}
		sourceLabel = preset.label()
	}

	if err := requireHTTPSURL(downloadURL); err != nil {
		return nil, "", "", fmt.Errorf("invalid geoip URL: %w", err)
	}
	if shaURL != "" {
		if err := requireHTTPSURL(shaURL); err != nil {
			return nil, "", "", fmt.Errorf("invalid sha256 URL: %w", err)
		}
	}
	if expectedSHA == "" && shaURL == "" {
		return nil, "", "", fmt.Errorf("remote GeoIP download requires SHA-256 verification: pass --sha256, --sha256-url, or use --source v2fly|loyalsoldier")
	}

	client, err := buildGeoIPHTTPClient(req.ProxyURL, req.HTTPClient)
	if err != nil {
		return nil, "", "", err
	}

	if expectedSHA == "" && shaURL != "" {
		shaBytes, err := fetchHTTPSBytes(ctx, client, shaURL, 64<<10)
		if err != nil {
			return nil, "", "", fmt.Errorf("download SHA-256 checksum from %s: %w", shaURL, err)
		}
		parsed, err := parseSHA256Checksum(string(shaBytes), filepath.Base(downloadURL))
		if err != nil {
			return nil, "", "", fmt.Errorf("parse SHA-256 checksum from %s: %w", shaURL, err)
		}
		expectedSHA = parsed
	}

	raw, err := fetchHTTPSBytes(ctx, client, downloadURL, MaxBytes)
	if err != nil {
		return nil, "", "", fmt.Errorf("download geoip.dat from %s: %w", downloadURL, err)
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if actual != expectedSHA {
		return nil, "", "", fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", downloadURL, actual, expectedSHA)
	}
	return raw, sourceLabel, actual, nil
}

func requireHTTPSURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("URL must use https:// with a valid host (%q)", raw)
	}
	return nil
}

func ValidSHA256(s string) bool {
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
		if !ValidSHA256(digest) {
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
	return &http.Client{
		Transport: tr,
		Timeout:   90 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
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
