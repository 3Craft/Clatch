package handoff

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
	"golang.org/x/net/proxy"
)

// DefaultProber verifies business recovery through the real proxy path with a target that
// is strictly forbidden from direct egress by the Clatch policy.
type DefaultProber struct {
	Now func() time.Time
}

func (p DefaultProber) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// VerifyProbeTargetForbidden checks that the configured readiness probe target is NOT allowed
// by the direct egress whitelist. Probes must never expand the whitelist.
func VerifyProbeTargetForbidden(cfg policy.RoutedConfig, probeCfg policy.HandoffProbeConfig) error {
	targetIP, err := resolveProbeTargetIP(probeCfg)
	if err != nil {
		return err
	}
	verdict := policy.Explain(targetIP, cfg.PolicyEntries())
	if verdict.Decision == "allow_direct" {
		return fmt.Errorf("readiness_probe target %s is permitted for direct egress by %s; choose a target forbidden from direct egress", targetIP, verdict.MatchedPrefix)
	}
	return nil
}

func resolveProbeTargetIP(probeCfg policy.HandoffProbeConfig) (netip.Addr, error) {
	if raw := strings.TrimSpace(probeCfg.TargetIP); raw != "" {
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.Is4() {
			return netip.Addr{}, fmt.Errorf("invalid readiness_probe target_ip %q", raw)
		}
		return addr.Unmap(), nil
	}
	u, err := url.Parse(strings.TrimSpace(probeCfg.TargetURL))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid readiness_probe target_url: %w", err)
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && addr.Is4() {
		return addr.Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("readiness_probe requires an IPv4 target_ip when target_url uses a domain host, so direct-egress prohibition can be proven offline")
}

// Probe retries HTTP/HTTPS requests through the configured proxy until the first successful
// response or MaxWindowMS expires, measuring proxy TCP connect and first successful response
// against the same monotonic start instant.
func (p DefaultProber) Probe(ctx context.Context, cfg policy.RoutedConfig, start time.Time) ProbeResult {
	if cfg.Handoff == nil || cfg.Handoff.ReadinessProbe == nil {
		return ProbeResult{
			Attempted:        false,
			Confidence:       ConfidenceUnobserved,
			ConfidenceReason: "readiness_probe_not_configured",
		}
	}
	probeCfg := *cfg.Handoff.ReadinessProbe
	if err := VerifyProbeTargetForbidden(cfg, probeCfg); err != nil {
		return ProbeResult{
			Attempted:        false,
			DirectForbidden:  false,
			Confidence:       ConfidenceDegraded,
			ConfidenceReason: "probe_target_not_direct_forbidden",
			Error:            err.Error(),
		}
	}

	reqTimeout := time.Duration(probeCfg.TimeoutMS) * time.Millisecond
	if reqTimeout <= 0 {
		reqTimeout = policy.DefaultProbeTimeoutMS * time.Millisecond
	}
	maxWindow := time.Duration(probeCfg.MaxWindowMS) * time.Millisecond
	if maxWindow <= 0 {
		maxWindow = policy.DefaultProbeMaxWindowMS * time.Millisecond
	}
	retryInterval := time.Duration(probeCfg.RetryIntervalMS) * time.Millisecond
	if retryInterval <= 0 {
		retryInterval = policy.DefaultProbeRetryIntervalMS * time.Millisecond
	}

	transport, err := buildProbeTransport(probeCfg.ProxyURL, reqTimeout)
	if err != nil {
		return ProbeResult{
			Attempted:        false,
			DirectForbidden:  true,
			Confidence:       ConfidenceDegraded,
			ConfidenceReason: "probe_transport_error",
			Error:            err.Error(),
		}
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   reqTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	windowCtx, cancel := context.WithTimeout(ctx, maxWindow)
	defer cancel()

	res := ProbeResult{
		Attempted:       true,
		DirectForbidden: true,
	}
	var lastErr string
	for {
		res.Attempts++
		tcpMS, readyMS, status, err := p.probeOnce(windowCtx, client, probeCfg.TargetURL, start)
		if tcpMS != nil && res.ProxyTCPMS == nil {
			res.ProxyTCPMS = tcpMS
		}
		if err == nil && status >= 200 && status < 400 {
			res.Succeeded = true
			res.HTTPStatus = status
			res.ProxyReadyMS = readyMS
			res.Confidence = ConfidenceConfirmed
			return res
		}
		if err != nil {
			lastErr = err.Error()
		} else {
			lastErr = fmt.Sprintf("unexpected HTTP status %d", status)
		}

		select {
		case <-windowCtx.Done():
			if ctx.Err() != nil {
				res.Confidence = ConfidenceUnobserved
				res.ConfidenceReason = "probe_cancelled"
			} else {
				res.Confidence = ConfidenceTimeout
				res.ConfidenceReason = "probe_window_expired"
			}
			res.Error = lastErr
			return res
		case <-time.After(retryInterval):
		}
	}
}

func (p DefaultProber) probeOnce(ctx context.Context, client *http.Client, targetURL string, start time.Time) (tcpMS *int64, readyMS *int64, status int, err error) {
	var connectDone *int64
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, cerr error) {
			if cerr == nil && connectDone == nil {
				ms := p.now().Sub(start).Milliseconds()
				if ms < 0 {
					ms = 0
				}
				connectDone = &ms
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return connectDone, nil, 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	ms := p.now().Sub(start).Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return connectDone, &ms, resp.StatusCode, nil
}

func buildProbeTransport(proxyRaw string, timeout time.Duration) (*http.Transport, error) {
	trimmed := strings.TrimSpace(proxyRaw)
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: -1}
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if strings.EqualFold(trimmed, "transparent") {
		tr.DialContext = dialer.DialContext
		return tr, nil
	}
	pu, err := url.Parse(trimmed)
	if err != nil {
		return nil, err
	}
	switch pu.Scheme {
	case "http":
		tr.Proxy = http.ProxyURL(pu)
		tr.DialContext = dialer.DialContext
	case "socks5", "socks5h":
		d, err := proxy.FromURL(pu, dialer)
		if err != nil {
			return nil, err
		}
		if cd, ok := d.(proxy.ContextDialer); ok {
			tr.DialContext = cd.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return d.Dial(network, addr)
			}
		}
	default:
		return nil, fmt.Errorf("unsupported probe proxy scheme %q", pu.Scheme)
	}
	return tr, nil
}
