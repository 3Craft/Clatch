package winhost

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/winguard"
)

var _ client.DraftDiagnoser = (*Host)(nil)

// ExplainDraft deliberately uses the effective Windows plan. It includes
// loopback, explicit and managed entries and excludes redundant subranges.
// The answer describes the proposed configuration, never current WFP state.
func (*Host) ExplainDraft(ctx context.Context, draft client.WindowsDraft, ip netip.Addr) (client.Explanation, error) {
	if err := ctx.Err(); err != nil {
		return client.Explanation{}, err
	}
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" {
		return client.Explanation{}, client.ErrInput
	}
	cfg := draftConfig(draft)
	plan, err := winguard.Plan(cfg)
	if err != nil {
		return client.Explanation{}, err
	}
	v, err := policy.ExplainWindows(ip, plan.DirectCIDRs)
	if err != nil {
		return client.Explanation{}, err
	}
	sources := policy.DirectSources{Static: cfg.DirectCIDRs, GeoIP: cfg.GeoIPCN, WindowsLoopback: true}
	return client.Explanation{Address: v.Address, Decision: v.Decision, Prefix: v.MatchedPrefix, Origins: sources.Origins(ip)}, nil
}

// An HTTPS probe needs an explicit local endpoint. Neither an unrecognized
// entry nor an unreachable proxy should ever turn into a direct probe.
func localProxy(server string) *url.URL {
	raw, scheme := strings.TrimSpace(server), "http"
	if strings.ContainsAny(raw, ";=") {
		var https, socks string
		for part := range strings.SplitSeq(raw, ";") {
			key, endpoint, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "https":
				https = strings.TrimSpace(endpoint)
			case "socks":
				socks = strings.TrimSpace(endpoint)
			}
		}
		raw = https
		if raw == "" {
			raw, scheme = socks, "socks5"
		}
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
			scheme, raw = u.Scheme, u.Host
		default:
			return nil
		}
	}
	if host, port, err := net.SplitHostPort(raw); err == nil && strings.EqualFold(host, "localhost") {
		raw = net.JoinHostPort("127.0.0.1", port)
	}
	endpoint, err := netip.ParseAddrPort(raw)
	if err != nil || endpoint.Port() == 0 || !endpoint.Addr().IsLoopback() || endpoint.Addr().Zone() != "" {
		return nil
	}
	return &url.URL{Scheme: scheme, Host: endpoint.String()}
}

func (h *Host) Check(ctx context.Context) (client.Health, error) {
	if err := ctx.Err(); err != nil {
		return client.Health{}, err
	}
	var proxy *url.URL
	if h.proxyServer != nil {
		proxy = localProxy(h.proxyServer())
	}
	return check(ctx, proxy, net.DefaultResolver.LookupNetIP, probeHTTPS)
}

func check(ctx context.Context, proxy *url.URL,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	probe func(context.Context, string, *url.URL) bool,
) (client.Health, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	outcome := func(ok bool) string {
		if ok {
			return "ok"
		}
		return "failed"
	}
	var out client.Health
	var group sync.WaitGroup
	group.Go(func() {
		target, _ := url.Parse(health.DefaultDirectURL)
		ips, err := lookup(ctx, "ip4", target.Hostname())
		out.DNS = outcome(err == nil && len(ips) > 0)
	})
	group.Go(func() {
		out.Direct = outcome(probe(ctx, health.DefaultDirectURL, nil))
	})
	if proxy != nil {
		group.Go(func() {
			out.Proxy = outcome(probe(ctx, health.DefaultProxyURL, proxy))
		})
	}
	group.Wait()
	return out, ctx.Err()
}

func probeHTTPS(ctx context.Context, target string, proxy *url.URL) bool {
	tr := &http.Transport{}
	if proxy != nil {
		tr.Proxy = http.ProxyURL(proxy)
	} else {
		// Never use environment proxies or an IPv6 address for the IPv4 test.
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		}
	}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false
	}
	res, err := c.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	if proxy == nil {
		return true
	}
	// A successful CONNECT alone says nothing about reaching the exit service.
	body, err := io.ReadAll(io.LimitReader(res.Body, 256))
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	return err == nil && ip.Is4()
}
