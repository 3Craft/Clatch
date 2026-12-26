package ipscore

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"clatch-gateway/internal/health"
)

// Keys never enter a report or preferences file. Desktop storage is opt-in.
type Keys struct{ Abuse, ProxyCheck string }

func Check(ctx context.Context, s Settings, keys Keys, previous Result) Result {
	if !s.Valid() {
		return Result{}
	}
	client := newProbeClient()
	defer client.CloseIdleConnections()
	return lookup(ctx, client, s, keys, previous)
}

func newProbeClient() *http.Client {
	// Leave routing to the OS and any active tunnel. The default HTTP
	// transport would also pick up proxy settings from the environment.
	return &http.Client{
		Transport: &http.Transport{},
		Timeout:   6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Never forward raw HTTP errors: they can contain API keys.
func get(ctx context.Context, c *http.Client, target, key string) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil
	}
	if key != "" {
		req.Header.Set("Key", key)
	}
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("Cache-Control", "no-cache")
	res, err := c.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	const limit = 65536
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil
	}
	return b
}

func lookup(ctx context.Context, c *http.Client, s Settings, keys Keys, previous Result) Result {
	ip := health.ParseExit(string(get(ctx, c, health.DefaultProxyURL, ""))).String()
	now := time.Now()
	if !public(ip) {
		return Result{Checked: now}
	}
	r := Result{IP: ip, Checked: now, Fetched: now}
	if ip == s.DirectIP {
		return evaluate(s, r, previous.IP)
	}
	// Never let a failed keyed lookup hide a later recovery behind the basic cache.
	expectedCoverage := 70
	if keys.Abuse != "" {
		expectedCoverage = 100
	}
	if age := now.Sub(previous.Fetched); previous.IP == ip && previous.Coverage == expectedCoverage && age >= 0 && age < TTL {
		previous.Checked = now
		return evaluate(s, previous, previous.IP)
	}
	var abuse struct {
		Data struct {
			IP         string `json:"ipAddress"`
			Confidence *int   `json:"abuseConfidenceScore"`
			Country    string `json:"countryCode"`
			Usage      string `json:"usageType"`
		}
	}
	var proxy struct {
		Type, Proxy, ISOCode, ASN string
		Risk                      *int
	}
	var raw map[string]json.RawMessage
	target := "https://proxycheck.io/v2/" + ip + "?vpn=1&asn=1&risk=1"
	if keys.ProxyCheck != "" {
		target += "&key=" + url.QueryEscape(keys.ProxyCheck)
	}
	var status string
	if json.Unmarshal(get(ctx, c, target, ""), &raw) == nil && json.Unmarshal(raw["status"], &status) == nil &&
		(status == "ok" || status == "warning") && json.Unmarshal(raw[ip], &proxy) == nil {
		r.Risk, r.Network, r.ASN = proxy.Risk, proxy.Type, proxy.ASN
		if strings.EqualFold(proxy.Proxy, "yes") && networkPoints(r.Network) != 0 {
			r.Network = "Proxy"
		}
		if country(proxy.ISOCode) {
			r.Country = proxy.ISOCode
		}
	}
	if keys.Abuse != "" {
		body := get(ctx, c, "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress="+ip, keys.Abuse)
		if json.Unmarshal(body, &abuse) == nil && abuse.Data.IP == ip {
			r.Abuse = abuse.Data.Confidence
			if networkPoints(r.Network) < 0 {
				r.Network = abuse.Data.Usage
			}
			if country(abuse.Data.Country) {
				r.Conflict = r.Country != "" && r.Country != abuse.Data.Country
				if r.Country == "" {
					r.Country = abuse.Data.Country
				}
			}
		}
	}
	if r.Country == "" {
		var geo struct {
			Success bool
			IP      string
			Country string `json:"country_code"`
		}
		if json.Unmarshal(get(ctx, c, "https://ipwho.is/"+ip, ""), &geo) == nil && geo.Success && geo.IP == ip && country(geo.Country) {
			r.Country = geo.Country
		}
	}
	if !validScore(r.Abuse) {
		r.Abuse = nil
	}
	if !validScore(r.Risk) {
		r.Risk = nil
	}
	return evaluate(s, r, previous.IP)
}
