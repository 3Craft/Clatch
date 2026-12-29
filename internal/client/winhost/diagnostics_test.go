package winhost

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

func TestExplainDraftUsesEffectivePlan(t *testing.T) {
	h := &Host{}
	draft := client.WindowsDraft{Text: "192.0.2.1\n198.51.100.1", GeoIPCN: []string{"198.51.100.0/24"}}
	for _, tc := range []struct{ ip, decision, prefix string }{
		{"127.0.0.1", "allow_direct", "127.0.0.0/8"},
		{"::1", "allow_loopback", "::1/128"},
		{"fd00::1", "deny_ipv6", ""},
		{"192.0.2.1", "allow_direct", "192.0.2.1/32"},
		{"198.51.100.1", "allow_direct", "198.51.100.0/24"},
		{"203.0.113.7", "deny_egress", ""},
	} {
		got, err := h.ExplainDraft(t.Context(), draft, netip.MustParseAddr(tc.ip))
		origins := policy.GrantOrigins{
			Loopback: tc.ip == "::1" || tc.ip == "127.0.0.1",
			Static:   tc.ip == "192.0.2.1" || tc.ip == "198.51.100.1",
			GeoIP:    tc.ip == "198.51.100.1",
		}
		if err != nil || got != (client.Explanation{Address: tc.ip, Decision: tc.decision, Prefix: tc.prefix, Origins: origins}) {
			t.Fatalf("explain %s: %+v, %v", tc.ip, got, err)
		}
	}
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := h.ExplainDraft(t.Context(), client.WindowsDraft{Text: "invalid"}, ip); err == nil {
		t.Fatal("invalid draft accepted")
	}
	if _, err := h.ExplainDraft(t.Context(), draft, netip.MustParseAddr("::ffff:192.0.2.1")); !errors.Is(err, client.ErrInput) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.ExplainDraft(ctx, draft, ip); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := h.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLocalProxy(t *testing.T) {
	for raw, want := range map[string]string{
		"127.0.0.1:7890": "http://127.0.0.1:7890",
		"LocalHost:3128": "http://127.0.0.1:3128",
		"http=127.0.0.1:7890;https=127.0.0.1:8888": "http://127.0.0.1:8888",
		"socks=127.0.0.1:1080":                     "socks5://127.0.0.1:1080",
		"socks5://[::1]:1080":                      "socks5://[::1]:1080",
	} {
		if got := localProxy(raw); got == nil || got.String() != want {
			t.Errorf("%q: %v, want %s", raw, got, want)
		}
	}
	for _, raw := range []string{"", "192.0.2.1:8080", "http://user@127.0.0.1:8888", "127.0.0.1:0", "https=proxy.example:3128", "http=127.0.0.1:7890", "file://127.0.0.1:7890", "http://localhost:8080/a.pac", "[::1%utun1]:8080"} {
		if got := localProxy(raw); got != nil {
			t.Errorf("%q: unexpected proxy %v", raw, got)
		}
	}
}

func TestCheckIsolatesProxyProbe(t *testing.T) {
	for _, tc := range []struct {
		server, want string
		reachable    bool
	}{
		{"", "", true}, {"proxy.example:3128", "", true}, {"127.0.0.1:7890", "ok", true}, {"127.0.0.1:7890", "failed", false},
	} {
		proxy := localProxy(tc.server)
		lookup := func(ctx context.Context, network, target string) ([]netip.Addr, error) {
			u, _ := url.Parse(health.DefaultDirectURL)
			if _, ok := ctx.Deadline(); !ok || network != "ip4" || target != u.Hostname() {
				t.Errorf("unexpected resolver request %s %s", network, target)
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}
		probe := func(_ context.Context, target string, endpoint *url.URL) bool {
			switch target {
			case health.DefaultDirectURL:
				if endpoint != nil {
					t.Error("proxy used for direct check")
				}
				return true
			case health.DefaultProxyURL:
				if endpoint == nil || endpoint != proxy {
					t.Error("attempted proxy test without explicit local proxy")
				}
				return tc.reachable
			default:
				t.Errorf("unexpected probe %s", target)
				return false
			}
		}
		got, err := check(t.Context(), proxy, lookup, probe)
		if err != nil || got != (client.Health{DNS: "ok", Direct: "ok", Proxy: tc.want}) {
			t.Fatalf("%s: %+v, %v", tc.server, got, err)
		}
	}
}
