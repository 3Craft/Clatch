package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/policy"
)

func TestExplainOnlyAcceptsLiveReaderAnswers(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	h := &Host{}
	for _, bad := range []netip.Addr{{}, netip.MustParseAddr("::1"), netip.MustParseAddr("::ffff:192.0.2.1")} {
		if _, err := h.Explain(t.Context(), bad); !errors.Is(err, client.ErrInput) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.Explain(ctx, ip); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := h.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	v := client.Explanation{Address: ip.String(), Decision: "deny_egress", Live: true}
	for _, invalid := range []reply{
		{}, {Status: &client.Status{}, Explanation: &v}, {List: &client.Whitelist{}, Explanation: &v},
		{Explanation: &client.Explanation{Address: ip.String(), Decision: v.Decision}},
		{Explanation: &client.Explanation{Address: "192.0.2.2", Decision: v.Decision, Live: true}},
	} {
		h.query = func(context.Context, string) (reply, error) { return invalid, nil }
		if _, err := h.Explain(t.Context(), ip); !errors.Is(err, client.ErrReaderQuery) {
			t.Errorf("accepted %+v", invalid)
		}
	}
}

func TestHealthProxyRequiresEvidence(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		expected, failed, tunnel, allowed, mismatch bool
		want                                        string
	}{
		{name: "matches configured exit", expected: true, want: "ok"},
		{name: "unverified route"},
		{name: "verified tunnel", tunnel: true, want: "ok"},
		{name: "direct peer", tunnel: true, allowed: true},
		{name: "rule mismatch", tunnel: true, mismatch: true},
		{name: "probe failed", failed: true, want: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := health.Defaults{DirectURL: "https://direct.example/"}
			if tc.expected {
				d.ExpectedExits = []netip.Addr{netip.MustParseAddr("203.0.113.9")}
			}
			h := &Host{query: func(_ context.Context, action string) (reply, error) {
				if tc.expected || tc.failed {
					t.Fatal("unexpected reader lookup")
				}
				if action == "status" {
					if !tc.tunnel {
						return reply{}, client.ErrReaderUnavailable
					}
					return statusReply(fixture(t, "status"))
				}
				if action != "explain 198.51.100.8" {
					t.Fatal(action)
				}
				v := client.Explanation{Live: true, Address: "198.51.100.8", Decision: "deny_egress", Mismatch: tc.mismatch}
				if tc.allowed {
					v.Decision, v.Prefix = "allow_direct", "198.51.100.0/24"
				}
				return reply{Explanation: &v}, nil
			}}
			probe := func(ctx context.Context, req health.Request) (health.Report, error) {
				if _, ok := ctx.Deadline(); !ok || !req.UseSystemDNS || req.ConfigPath != policy.DefaultConfigPath || req.DirectURL != d.DirectURL || !slices.Equal(req.Exits, d.ExpectedExits) {
					t.Fatalf("unexpected probe request %+v", req)
				}
				var r health.Report
				if err := json.Unmarshal([]byte(`{"passed":true,"http":[{"role":"direct","state":"passed","peer":"192.0.2.2"},{"role":"proxy","state":"passed","peer":"198.51.100.8","exit_ip":"203.0.113.9"}]}`), &r); err != nil {
					t.Fatal(err)
				}
				if tc.failed {
					r.Passed = false
					r.HTTP[1].State = "failed"
					return r, errors.New("timeout")
				}
				return r, nil
			}
			lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
				if network != "ip4" || host != "direct.example" {
					t.Fatal(network, host)
				}
				return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
			}
			got, err := h.check(t.Context(), d, probe, lookup)
			if err != nil || got != (client.Health{DNS: "ok", Direct: "ok", Proxy: tc.want}) {
				t.Fatalf("health=%+v, %v", got, err)
			}
		})
	}
}

func TestDirectDomainFailureDoesNotImplyTotalDNSFailure(t *testing.T) {
	probe := func(context.Context, health.Request) (health.Report, error) {
		var r health.Report
		if err := json.Unmarshal([]byte(`{"passed":false,"http":[{"role":"direct","state":"failed"},{"role":"proxy","state":"passed"}]}`), &r); err != nil {
			t.Fatal(err)
		}
		return r, errors.New("no such host")
	}
	for _, tc := range []struct {
		proxyURL, resolve, want string
	}{
		{"", "ip.fm", "partial"},
		{"https://proxy.example/", "proxy.example", "partial"},
		{"https://proxy.example/", "", "failed"},
		{"https://192.0.2.1/", "192.0.2.1", "failed"},
	} {
		d := health.Defaults{DirectURL: "https://direct.example/", ProxyURL: tc.proxyURL, ExpectedExits: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
		lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network != "ip4" || host == "" || host == "192.0.2.1" {
				t.Fatal(network, host)
			}
			if host == tc.resolve {
				return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
			}
			return nil, errors.New("no such host")
		}
		got, err := (&Host{}).check(t.Context(), d, probe, lookup)
		if err != nil || got != (client.Health{DNS: tc.want, Direct: "failed", Proxy: "ok"}) {
			t.Fatal(tc, got, err)
		}
	}
}
