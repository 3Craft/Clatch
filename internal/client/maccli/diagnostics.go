package maccli

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/health"
	"clatch-gateway/internal/macreader/protocol"
	"clatch-gateway/internal/policy"
)

var _ client.Diagnoser = (*Host)(nil)

// Explain uses the authenticated reader because the current PF table and
// policy are normally unreadable to the logged-in desktop account.
func (h *Host) Explain(ctx context.Context, ip netip.Addr) (client.Explanation, error) {
	if err := ctx.Err(); err != nil {
		return client.Explanation{}, err
	}
	if !ip.Is4() {
		return client.Explanation{}, client.ErrInput
	}
	return h.ExplainFlow(ctx, ip, policy.Flow{})
}

func (h *Host) ExplainFlow(ctx context.Context, ip netip.Addr, flow policy.Flow) (client.Explanation, error) {
	if err := ctx.Err(); err != nil {
		return client.Explanation{}, err
	}
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" || !flow.Valid() {
		return client.Explanation{}, client.ErrInput
	}
	r, err := h.query(ctx, protocol.FlowQuery(ip, flow))
	if err != nil {
		return client.Explanation{}, err
	}
	v := r.Explanation
	if v == nil || r.List != nil || r.Status != nil || r.Plan != nil || !v.Live || v.Address != ip.String() || v.Decision == "" || v.Flow != flow {
		return client.Explanation{}, client.ErrReaderQuery
	}
	return *v, nil
}

// Run the same checks as the CLI under the desktop account. The privileged
// reader never makes a network request or discloses the user's probe targets.
func (h *Host) Check(ctx context.Context) (client.Health, error) {
	if err := ctx.Err(); err != nil {
		return client.Health{}, err
	}
	d, err := health.ReadDefaults(policy.DefaultConfigPath)
	if err != nil {
		return client.Health{}, err
	}
	return h.check(ctx, d, health.Check, net.DefaultResolver.LookupNetIP)
}

func (h *Host) check(ctx context.Context, d health.Defaults,
	probe func(context.Context, health.Request) (health.Report, error),
	lookup func(context.Context, string, string) ([]netip.Addr, error),
) (client.Health, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	report, probeErr := probe(ctx, health.Request{
		ConfigPath: policy.DefaultConfigPath, UseSystemDNS: true,
		DirectURL: d.DirectURL, ProxyURL: d.ProxyURL, Exits: d.ExpectedExits,
		EmptyAAAA: d.EmptyAAAA, DNSProbes: d.DNSProbes,
	})
	if err := ctx.Err(); err != nil {
		return client.Health{}, err
	}
	// Failed probes still have useful results for the other targets.
	data, err := json.Marshal(report)
	if err != nil {
		return client.Health{}, err
	}
	result, err := client.DecodeHealth(data)
	if err != nil {
		if probeErr != nil {
			return client.Health{}, probeErr
		}
		return client.Health{}, err
	}
	// The macOS CLI uses the system resolver, so no standalone DNS records
	// are emitted. Check the direct target with the same resolver explicitly.
	if result.DNS == "" {
		target := d.DirectURL
		if target == "" {
			target = health.DefaultDirectURL
		}
		u, err := url.Parse(target)
		if err == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
			result.DNS = "failed"
			if ips, err := lookup(ctx, "ip4", u.Hostname()); err == nil && len(ips) > 0 {
				result.DNS = "ok"
			}
		}
	}
	// An HTTPS response from the exit service may itself have gone direct.
	// Without an expected exit, require a verified tunnel and evidence that
	// the current rules would have denied direct access to the actual peer.
	if result.Proxy == "ok" && len(d.ExpectedExits) == 0 {
		result.Proxy = ""
		status, err := h.Status(ctx)
		if err == nil && (status.State == "healthy" || status.State == "pending") && status.Verify != nil &&
			status.Verify.PFEnabled && len(status.Verify.TUNDevices) > 0 {
			for _, p := range report.HTTP {
				if p.Role == "proxy" && p.Peer.Is4() && p.Peer.IsGlobalUnicast() {
					v, err := h.Explain(ctx, p.Peer)
					if err == nil && !v.Mismatch && v.Decision == "deny_egress" {
						result.Proxy = "ok"
					}
				}
			}
		}
	}
	return result, ctx.Err()
}
