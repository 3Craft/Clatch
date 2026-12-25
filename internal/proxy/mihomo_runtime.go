package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

const (
	MihomoErrTimeout     = "timeout"
	MihomoErrAuthFailed  = "auth_failed"
	MihomoErrUnreachable = "unreachable"
	MihomoErrNotFound    = "not_found"
	MihomoErrHTTP        = "http_error"
	MihomoErrDecode      = "decode_error"
	MihomoErrSecret      = "secret_error"
)

// MihomoAPIError classifies external Mihomo controller errors without exposing secrets.
type MihomoAPIError struct {
	Kind       string
	StatusCode int
	Message    string
	Err        error
}

func (e *MihomoAPIError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("mihomo api %s (http %d): %s", e.Kind, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("mihomo api %s: %s", e.Kind, e.Message)
}

func (e *MihomoAPIError) Unwrap() error { return e.Err }

func (e *MihomoAPIError) Retryable() bool {
	return e.Kind == MihomoErrTimeout || e.Kind == MihomoErrUnreachable
}

// MihomoVersion holds non-secret version metadata returned by GET /version.
type MihomoVersion struct {
	Meta    bool   `json:"meta,omitempty"`
	Version string `json:"version"`
}

// MihomoConnectionMetadata captures fields returned by Mihomo GET /connections.
// OutboundInterface / OutboundSourceIP are optional egress-attribution fields that
// some Mihomo builds do not expose; when absent, attribution refuses to guess.
type MihomoConnectionMetadata struct {
	Network           string `json:"network"`
	Type              string `json:"type"`
	SourceIP          string `json:"sourceIP"`
	SourcePort        string `json:"sourcePort"`
	DestinationIP     string `json:"destinationIP"`
	DestinationPort   string `json:"destinationPort"`
	RemoteDestination string `json:"remoteDestination"`
	Host              string `json:"host"`
	InboundName       string `json:"inboundName"`
	DNSMode           string `json:"dnsMode"`

	// Optional egress-evidence fields (not present in all Mihomo versions).
	OutboundInterface string `json:"outboundInterface,omitempty"`
	OutboundSourceIP  string `json:"outboundSourceIP,omitempty"`
	OutInterface      string `json:"outInterface,omitempty"`
	InterfaceName     string `json:"interfaceName,omitempty"`
}

// OutboundDevice returns an explicitly reported egress interface name if present.
func (m MihomoConnectionMetadata) OutboundDevice() string {
	for _, cand := range []string{m.OutboundInterface, m.OutInterface} {
		if trimmed := strings.TrimSpace(cand); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// MihomoConnection represents one logical entry from GET /connections.
type MihomoConnection struct {
	ID       string                   `json:"id"`
	Metadata MihomoConnectionMetadata `json:"metadata"`
	Chains   []string                 `json:"chains"`
	Rule     string                   `json:"rule"`
	Start    string                   `json:"start"`
	Upload   int64                    `json:"upload"`
	Download int64                    `json:"download"`
}

// MihomoConnectionsSnapshot is the decoded response of GET /connections.
type MihomoConnectionsSnapshot struct {
	DownloadTotal int64              `json:"downloadTotal"`
	UploadTotal   int64              `json:"uploadTotal"`
	Connections   []MihomoConnection `json:"connections"`
}

// AttributionRequest specifies the old uplink identity and protected destinations.
type AttributionRequest struct {
	OldDevice         string
	OldSourceIP       netip.Addr
	ProtectedPrefixes []netip.Prefix
}

// AttributionResult summarizes which logical Mihomo connections can be reliably attributed
// to the old uplink without guessing from client IP, domain, or proxy node name.
type AttributionResult struct {
	TotalConnections    int      `json:"total_connections"`
	EvidenceAvailable   bool     `json:"evidence_available"`
	MatchedIDs          []string `json:"matched_ids,omitempty"`
	ProtectedSkipped    int      `json:"protected_skipped"`
	OtherUplinkCount    int      `json:"other_uplink_count"`
	UnattributableCount int      `json:"unattributable_count"`
	SkipReason          string   `json:"skip_reason,omitempty"`
}

// AttributeMihomoConnections selects only connections carrying explicit egress evidence matching
// OldDevice or OldSourceIP, while preserving protected destinations and never guessing.
func AttributeMihomoConnections(conns []MihomoConnection, req AttributionRequest) AttributionResult {
	res := AttributionResult{TotalConnections: len(conns)}
	for _, c := range conns {
		if isProtectedDestination(c.Metadata, req.ProtectedPrefixes) {
			res.ProtectedSkipped++
			continue
		}
		outDev := c.Metadata.OutboundDevice()
		outIP, hasOutIP := parseOptionalIP(c.Metadata.OutboundSourceIP)
		if (outDev == "" && !hasOutIP) || (c.Metadata.OutboundSourceIP != "" && !hasOutIP) ||
			(c.Metadata.OutInterface != "" && c.Metadata.OutboundInterface != "" && c.Metadata.OutInterface != c.Metadata.OutboundInterface) {
			res.UnattributableCount++
			continue
		}
		devMatch := outDev != "" && req.OldDevice != "" && outDev == req.OldDevice
		ipMatch := hasOutIP && req.OldSourceIP.IsValid() && outIP == req.OldSourceIP.Unmap()
		if outDev != "" && req.OldDevice != "" && req.OldSourceIP.IsValid() && hasOutIP && devMatch != ipMatch {
			res.UnattributableCount++
			continue
		}
		res.EvidenceAvailable = true
		if devMatch || ipMatch {
			if c.ID != "" {
				res.MatchedIDs = append(res.MatchedIDs, c.ID)
			}
		} else {
			res.OtherUplinkCount++
		}
	}
	switch {
	case res.UnattributableCount > 0 && !res.EvidenceAvailable:
		res.SkipReason = "mihomo_attribution_unavailable"
	case res.UnattributableCount > 0:
		res.SkipReason = "partial_mihomo_attribution"
	}
	return res
}

func isProtectedDestination(m MihomoConnectionMetadata, protected []netip.Prefix) bool {
	if len(protected) == 0 {
		return false
	}
	for _, raw := range []string{m.DestinationIP, m.RemoteDestination} {
		if addr, ok := parseOptionalIP(raw); ok {
			if policy.Match(protected, netip.PrefixFrom(addr, addr.BitLen())) {
				return true
			}
		}
	}
	return false
}

func parseOptionalIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	return netip.Addr{}, false
}

// MihomoCloseReport records verified outcomes of targeted per-ID connection closures.
type MihomoCloseReport struct {
	Requested      int    `json:"requested"`
	Closed         int    `json:"closed"`
	AlreadyGone    int    `json:"already_gone"`
	Remaining      int    `json:"remaining"`
	Failed         int    `json:"failed"`
	Verified       bool   `json:"verified"`
	ErrorKind      string `json:"error_kind,omitempty"`
	ErrorMessage   string `json:"error_message,omitempty"`
	PostTotalCount int    `json:"post_total_count"`
}

// MihomoSecretLoader retrieves the controller bearer token locally without exposing it in args or logs.
type MihomoSecretLoader func(ctx context.Context) (string, error)

// MihomoRuntimeClient talks to an externally managed Mihomo HTTP controller (e.g. OpenClash).
// It intentionally exposes only read operations and targeted per-ID DELETE /connections/{id},
// never bulk DELETE /connections.
type MihomoRuntimeClient struct {
	baseURL      string
	httpClient   *http.Client
	timeout      time.Duration
	maxRetries   int
	retryBackoff time.Duration
	loadSecret   MihomoSecretLoader
}

// NewMihomoRuntimeClient builds a bounded, loopback-only client from ExternalMihomoConfig.
func NewMihomoRuntimeClient(cfg policy.ExternalMihomoConfig) (*MihomoRuntimeClient, error) {
	raw := strings.TrimSpace(cfg.Controller)
	if raw == "" {
		return nil, fmt.Errorf("mihomo controller address is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Port() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return nil, fmt.Errorf("invalid mihomo controller address")
	}
	if !isLoopbackEndpoint(u.Hostname()) {
		return nil, fmt.Errorf("refusing non-loopback mihomo controller %q", u.Hostname())
	}
	timeout := time.Duration(cfg.EffectiveTimeoutMS()) * time.Millisecond
	retries := cfg.MaxRetries
	if retries == 0 && cfg.TimeoutMS == 0 {
		retries = policy.DefaultMihomoMaxRetries
	}
	if retries < 0 {
		retries = 0
	}
	if retries > 3 {
		retries = 3
	}

	var loader MihomoSecretLoader
	switch {
	case cfg.SecretFile != "":
		path := cfg.SecretFile
		loader = func(_ context.Context) (string, error) {
			return readRestrictedSecretFile(path)
		}
	case cfg.SecretUCIOption != "":
		opt := cfg.SecretUCIOption
		loader = func(ctx context.Context) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			out, err := system.CommandStdoutContext(ctx, "", "uci", "-q", "get", opt)
			if err != nil {
				return "", &MihomoAPIError{Kind: MihomoErrSecret, Message: "failed to read mihomo secret from local UCI", Err: err}
			}
			return strings.TrimSpace(string(out)), nil
		}
	}

	return &MihomoRuntimeClient{
		baseURL: strings.TrimRight(u.String(), "/"),
		httpClient: &http.Client{Timeout: timeout, Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				// Never route "localhost" through a resolver or an environment proxy.
				if strings.EqualFold(u.Hostname(), "localhost") {
					addr = net.JoinHostPort("127.0.0.1", u.Port())
				}
				return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
			},
		}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		timeout:      timeout,
		maxRetries:   retries,
		retryBackoff: 100 * time.Millisecond,
		loadSecret:   loader,
	}, nil
}

func readRestrictedSecretFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", &MihomoAPIError{Kind: MihomoErrSecret, Message: "mihomo secret file is unreadable", Err: err}
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0137 != 0 || info.Size() > 65536 {
		return "", &MihomoAPIError{Kind: MihomoErrSecret, Message: "use a private regular mihomo secret file (0600 or 0640)"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", &MihomoAPIError{Kind: MihomoErrSecret, Message: "mihomo secret file read failed", Err: err}
	}
	return strings.TrimSpace(string(data)), nil
}

func isLoopbackEndpoint(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// Version queries GET /version on the external Mihomo controller.
func (c *MihomoRuntimeClient) Version(ctx context.Context) (MihomoVersion, error) {
	body, status, err := c.doWithRetry(ctx, http.MethodGet, "/version")
	if err != nil {
		return MihomoVersion{}, err
	}
	if status != http.StatusOK {
		return MihomoVersion{}, classifyHTTPStatus(status)
	}
	var v MihomoVersion
	if err := json.Unmarshal(body, &v); err != nil {
		return MihomoVersion{}, &MihomoAPIError{Kind: MihomoErrDecode, Message: "invalid /version JSON response", Err: err}
	}
	return v, nil
}

// Connections queries GET /connections on the external Mihomo controller.
func (c *MihomoRuntimeClient) Connections(ctx context.Context) (MihomoConnectionsSnapshot, error) {
	body, status, err := c.doWithRetry(ctx, http.MethodGet, "/connections")
	if err != nil {
		return MihomoConnectionsSnapshot{}, err
	}
	if status != http.StatusOK {
		return MihomoConnectionsSnapshot{}, classifyHTTPStatus(status)
	}
	var snap MihomoConnectionsSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return MihomoConnectionsSnapshot{}, &MihomoAPIError{Kind: MihomoErrDecode, Message: "invalid /connections JSON response", Err: err}
	}
	return snap, nil
}

// CloseConnection closes one specific connection ID via DELETE /connections/{id}.
// Returns (true, nil) when closed, (false, nil) when already gone (404).
func (c *MihomoRuntimeClient) CloseConnection(ctx context.Context, id string) (closed bool, err error) {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 128 || strings.IndexFunc(id, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '_' || r == '-')
	}) != -1 {
		return false, fmt.Errorf("invalid connection id")
	}
	_, status, err := c.doWithRetry(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id))
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusOK, http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, classifyHTTPStatus(status)
	}
}

// CloseAndVerify closes the provided attributed connection IDs individually and re-reads
// GET /connections to confirm post-cleanup state.
func (c *MihomoRuntimeClient) CloseAndVerify(ctx context.Context, ids []string) MihomoCloseReport {
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" && !slices.Contains(unique, id) {
			unique = append(unique, id)
		}
	}
	rep := MihomoCloseReport{Requested: len(unique)}
	if len(unique) == 0 {
		return rep
	}

	targetSet := make(map[string]bool, len(unique))
	for _, id := range unique {
		targetSet[id] = true
		closed, err := c.CloseConnection(ctx, id)
		if err != nil {
			rep.Failed++
			var apiErr *MihomoAPIError
			if errors.As(err, &apiErr) {
				rep.ErrorKind = apiErr.Kind
				rep.ErrorMessage = apiErr.Message
				// Stop immediately on auth failure to avoid spamming invalid credentials.
				if apiErr.Kind == MihomoErrAuthFailed || apiErr.Kind == MihomoErrSecret {
					rep.Remaining = len(unique) - rep.Closed - rep.AlreadyGone
					return rep
				}
			} else {
				rep.ErrorKind = MihomoErrHTTP
				rep.ErrorMessage = err.Error()
			}
			continue
		}
		if closed {
			rep.Closed++
		} else {
			rep.AlreadyGone++
		}
	}

	post, err := c.Connections(ctx)
	if err != nil {
		var apiErr *MihomoAPIError
		if errors.As(err, &apiErr) {
			rep.ErrorKind = apiErr.Kind
			rep.ErrorMessage = "post-close verification failed: " + apiErr.Message
		} else {
			rep.ErrorKind = MihomoErrHTTP
			rep.ErrorMessage = "post-close verification failed: " + err.Error()
		}
		rep.Remaining = len(unique) - rep.AlreadyGone
		rep.Closed = 0
		return rep
	}
	rep.Verified = true
	rep.PostTotalCount = len(post.Connections)
	stillPresent := 0
	for _, conn := range post.Connections {
		if targetSet[conn.ID] {
			stillPresent++
		}
	}
	rep.Remaining = stillPresent
	// If a DELETE returned 204/200 but the connection still exists in post-check, adjust Closed down.
	if rep.Closed > len(unique)-rep.AlreadyGone-stillPresent {
		adjusted := len(unique) - rep.AlreadyGone - stillPresent
		if adjusted < 0 {
			adjusted = 0
		}
		rep.Closed = adjusted
	}
	return rep
}

func (c *MihomoRuntimeClient) doWithRetry(ctx context.Context, method, path string) ([]byte, int, error) {
	var secret string
	if c.loadSecret != nil {
		var err error
		secret, err = c.loadSecret(ctx)
		if err != nil {
			return nil, 0, err
		}
	}
	attempts := c.maxRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, 0, &MihomoAPIError{Kind: MihomoErrTimeout, Message: "request cancelled during retry", Err: ctx.Err()}
			case <-time.After(c.retryBackoff * time.Duration(attempt)):
			}
		}
		body, status, err := c.doOnce(ctx, method, path, secret)
		if err == nil {
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				return nil, status, classifyHTTPStatus(status)
			}
			return body, status, nil
		}
		lastErr = err
		var apiErr *MihomoAPIError
		if !errors.As(err, &apiErr) || !apiErr.Retryable() {
			return nil, 0, err
		}
	}
	return nil, 0, lastErr
}

func (c *MihomoRuntimeClient) doOnce(ctx context.Context, method, path, secret string) ([]byte, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, c.baseURL+path, nil)
	if err != nil {
		return nil, 0, &MihomoAPIError{Kind: MihomoErrHTTP, Message: "construct request failed", Err: err}
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
			return nil, 0, &MihomoAPIError{Kind: MihomoErrTimeout, Message: "controller request timed out", Err: err}
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, 0, &MihomoAPIError{Kind: MihomoErrTimeout, Message: "controller request timed out", Err: err}
		}
		return nil, 0, &MihomoAPIError{Kind: MihomoErrUnreachable, Message: "controller unreachable", Err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, resp.StatusCode, &MihomoAPIError{Kind: MihomoErrHTTP, StatusCode: resp.StatusCode, Message: "failed reading controller response", Err: err}
	}
	return body, resp.StatusCode, nil
}

func classifyHTTPStatus(status int) *MihomoAPIError {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return &MihomoAPIError{Kind: MihomoErrAuthFailed, StatusCode: status, Message: "controller rejected bearer credentials"}
	case http.StatusNotFound:
		return &MihomoAPIError{Kind: MihomoErrNotFound, StatusCode: status, Message: "resource not found"}
	default:
		return &MihomoAPIError{Kind: MihomoErrHTTP, StatusCode: status, Message: http.StatusText(status)}
	}
}
