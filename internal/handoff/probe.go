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
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
	"golang.org/x/net/proxy"
)

// ProbeAuth holds local proxy credentials loaded from a private file or UCI option.
// Credentials must never be embedded in proxy_url or emitted in logs and errors.
type ProbeAuth struct {
	Username string
	Password string
}

// DefaultProber verifies business recovery through the real proxy path with a target that
// is strictly forbidden from direct egress by the Clatch policy.
type DefaultProber struct {
	Now      func() time.Time
	LoadAuth func(ctx context.Context, cfg policy.HandoffProbeConfig) (ProbeAuth, error)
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
	// The daemon may outlive a GeoIP or subscription update. Check the current
	// on-disk policy as well as the launch snapshot and fail closed on read errors.
	current, err := policy.ReadSource(cfg.Policy)
	if err != nil {
		return fmt.Errorf("cannot verify the current direct policy")
	}
	target := netip.PrefixFrom(targetIP, 32)
	if policy.Match(cfg.DirectPrefixes(), target) || policy.Match(current.Prefixes, target) {
		return fmt.Errorf("readiness_probe target is allowed by the direct policy")
	}
	return nil
}

func resolveProbeTargetIP(probeCfg policy.HandoffProbeConfig) (netip.Addr, error) {
	u, err := url.Parse(strings.TrimSpace(probeCfg.TargetURL))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return netip.Addr{}, fmt.Errorf("invalid readiness_probe target URL")
	}
	addr, parseErr := netip.ParseAddr(u.Hostname())
	if parseErr != nil && u.Scheme != "https" {
		return netip.Addr{}, fmt.Errorf("domain probes require HTTPS and a pinned IPv4 address")
	}
	if raw := strings.TrimSpace(probeCfg.TargetIP); raw != "" {
		pin, e := netip.ParseAddr(raw)
		if e != nil || !pin.Is4() || (parseErr == nil && addr != pin) {
			return netip.Addr{}, fmt.Errorf("probe target_ip conflicts with the target URL")
		}
		addr = pin
	}
	if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.As4()[0] == 0 || addr.As4()[0] >= 240 ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(addr) || netip.MustParsePrefix("198.18.0.0/15").Contains(addr) {
		return netip.Addr{}, fmt.Errorf("readiness_probe requires a public IPv4 target")
	}
	return addr, nil
}

// The proxy sees the same IPv4 address checked against policy. HTTPS retains
// the original Host header and certificate name without proxy-side DNS.
func pinnedProbeURL(cfg policy.HandoffProbeConfig, tr *http.Transport) (string, string) {
	u, _ := url.Parse(strings.TrimSpace(cfg.TargetURL))
	host := u.Host
	if raw := strings.TrimSpace(cfg.TargetIP); raw != "" && u.Scheme == "https" {
		tr.TLSClientConfig.ServerName = u.Hostname()
		if port := u.Port(); port != "" {
			u.Host = net.JoinHostPort(raw, port)
		} else {
			u.Host = raw
		}
	}
	return u.String(), host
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

	authLoader := p.LoadAuth
	if authLoader == nil {
		authLoader = func(loadCtx context.Context, cfg policy.HandoffProbeConfig) (ProbeAuth, error) {
			return loadProbeAuth(loadCtx, cfg, reqTimeout)
		}
	}

	var (
		policyErr error
		auth      ProbeAuth
		authErr   error
		prepWG    sync.WaitGroup
	)
	prepWG.Add(2)
	go func() {
		defer prepWG.Done()
		policyErr = VerifyProbeTargetForbidden(cfg, probeCfg)
	}()
	go func() {
		defer prepWG.Done()
		auth, authErr = authLoader(ctx, probeCfg)
	}()
	prepWG.Wait()

	if policyErr != nil {
		return ProbeResult{
			Attempted:        false,
			DirectForbidden:  false,
			Confidence:       ConfidenceDegraded,
			ConfidenceReason: "probe_target_not_direct_forbidden",
			Error:            policyErr.Error(),
		}
	}
	if authErr != nil {
		return ProbeResult{
			Attempted:        false,
			DirectForbidden:  true,
			Confidence:       ConfidenceDegraded,
			ConfidenceReason: "probe_auth_error",
			Error:            authErr.Error(),
		}
	}

	transport, err := buildProbeTransport(probeCfg.ProxyURL, auth, reqTimeout)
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
	targetURL, host := pinnedProbeURL(probeCfg, transport)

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
		tcpMS, readyMS, status, err := p.probeOnce(windowCtx, client, targetURL, host, start)
		if tcpMS != nil && res.LocalProxyTCPMS == nil {
			res.LocalProxyTCPMS = tcpMS
		}
		if err == nil && status >= 200 && status < 300 {
			res.Succeeded = true
			res.HTTPStatus = status
			res.ProxyReadyMS = readyMS
			res.Confidence = ConfidenceConfirmed
			return res
		}
		if err != nil {
			lastErr = "proxy request failed"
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

func (p DefaultProber) probeOnce(ctx context.Context, client *http.Client, targetURL, host string, start time.Time) (tcpMS *int64, readyMS *int64, status int, err error) {
	var connectDone atomic.Pointer[int64]
	trace := &httptrace.ClientTrace{
		ConnectDone: func(_, _ string, cerr error) {
			if cerr == nil {
				ms := p.now().Sub(start).Milliseconds()
				if ms < 0 {
					ms = 0
				}
				connectDone.CompareAndSwap(nil, &ms)
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Close = true
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		return connectDone.Load(), nil, 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil {
		return connectDone.Load(), nil, 0, err
	}
	ms := p.now().Sub(start).Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return connectDone.Load(), &ms, resp.StatusCode, nil
}

func loadProbeAuth(ctx context.Context, cfg policy.HandoffProbeConfig, timeout time.Duration) (ProbeAuth, error) {
	switch {
	case cfg.ProxyAuthFile != "":
		return readRestrictedProbeAuthFile(cfg.ProxyAuthFile)
	case cfg.ProxyUsernameUCIOption != "" || cfg.ProxyPasswordUCIOption != "":
		if cfg.ProxyUsernameUCIOption == "" || cfg.ProxyPasswordUCIOption == "" {
			return ProbeAuth{}, fmt.Errorf("probe proxy UCI credentials require both username and password options")
		}
		uciCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		userOut, err := system.CommandStdoutContext(uciCtx, "", "uci", "-q", "get", cfg.ProxyUsernameUCIOption)
		if err != nil {
			return ProbeAuth{}, fmt.Errorf("failed to read probe proxy username from local UCI")
		}
		passOut, err := system.CommandStdoutContext(uciCtx, "", "uci", "-q", "get", cfg.ProxyPasswordUCIOption)
		if err != nil {
			return ProbeAuth{}, fmt.Errorf("failed to read probe proxy password from local UCI")
		}
		user := strings.TrimSpace(string(userOut))
		pass := strings.TrimSpace(string(passOut))
		if user == "" || strings.ContainsAny(user, "\r\n") || strings.ContainsAny(pass, "\r\n") {
			return ProbeAuth{}, fmt.Errorf("invalid probe proxy credentials from local UCI")
		}
		return ProbeAuth{Username: user, Password: pass}, nil
	default:
		return ProbeAuth{}, nil
	}
}

func readRestrictedProbeAuthFile(path string) (ProbeAuth, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return ProbeAuth{}, fmt.Errorf("probe proxy auth file is unreadable")
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 || (runtime.GOOS != "windows" && info.Mode().Perm()&0137 != 0) {
		return ProbeAuth{}, fmt.Errorf("use a private regular probe proxy auth file (0600 or 0640)")
	}
	f, err := os.Open(path)
	if err != nil {
		return ProbeAuth{}, fmt.Errorf("probe proxy auth file read failed")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() ||
		(runtime.GOOS != "windows" && opened.Mode().Perm()&0137 != 0) {
		return ProbeAuth{}, fmt.Errorf("probe proxy auth file changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return ProbeAuth{}, fmt.Errorf("probe proxy auth file read failed")
	}
	line := strings.TrimRight(string(raw), "\r\n")
	if strings.ContainsAny(line, "\r\n") {
		return ProbeAuth{}, fmt.Errorf("probe proxy auth file must contain a single username:password line")
	}
	user, pass, ok := strings.Cut(line, ":")
	if !ok || user == "" {
		return ProbeAuth{}, fmt.Errorf("probe proxy auth file must use username:password format")
	}
	return ProbeAuth{Username: user, Password: pass}, nil
}

func buildProbeTransport(proxyRaw string, auth ProbeAuth, timeout time.Duration) (*http.Transport, error) {
	trimmed := strings.TrimSpace(proxyRaw)
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: -1}
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	pu, err := url.Parse(trimmed)
	if err != nil || pu.Port() == "" || pu.User != nil || pu.RawQuery != "" || pu.Fragment != "" || (pu.Path != "" && pu.Path != "/") {
		return nil, fmt.Errorf("probe requires an explicit loopback proxy")
	}
	if host, e := netip.ParseAddr(pu.Hostname()); e != nil || !host.IsLoopback() {
		return nil, fmt.Errorf("probe requires a numeric loopback proxy")
	}
	switch pu.Scheme {
	case "http":
		proxyURL := *pu
		if auth.Username != "" {
			proxyURL.User = url.UserPassword(auth.Username, auth.Password)
		}
		tr.Proxy = http.ProxyURL(&proxyURL)
		tr.DialContext = dialer.DialContext
	case "socks5", "socks5h":
		var sockAuth *proxy.Auth
		if auth.Username != "" {
			sockAuth = &proxy.Auth{User: auth.Username, Password: auth.Password}
		}
		d, err := proxy.SOCKS5("tcp", pu.Host, sockAuth, dialer)
		if err != nil {
			return nil, fmt.Errorf("cannot configure local SOCKS proxy")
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
