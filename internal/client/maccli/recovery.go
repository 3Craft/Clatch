package maccli

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
)

var _ client.RecoveryHost = (*Host)(nil)

func (h *Host) SetFollow(ctx context.Context, name string, follow bool) (client.Whitelist, error) {
	action := "unfollow"
	if follow {
		action = "follow"
	}
	w, err := h.whitelist(ctx, request{action: action, cidr: name})
	if err == nil {
		if _, ok := w.FollowedNodes[name]; ok != follow {
			return client.Whitelist{}, client.ErrAppliedUnverified
		}
	}
	return w, err
}

func (h *Host) RepairRules(ctx context.Context) (client.Status, error) {
	return h.readStatus(ctx, request{action: "repair-rules"})
}

// Inspect interface addresses and the local routing table only. Do not include
// route counters or lifetimes, which would continuously reset the debounce.
func (h *Host) NetworkKey(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	data, err := h.run(ctx, "", "/sbin/route", "-n", "get", "default")
	if err != nil {
		return ""
	}
	var fields []string
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && (f[0] == "gateway:" || f[0] == "interface:") {
			fields = append(fields, f[1])
		}
	}
	if len(fields) == 0 {
		return ""
	}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if prefix, err := netip.ParsePrefix(a.String()); err == nil && prefix.Addr().Is4() {
				fields = append(fields, i.Name+"="+prefix.String())
			}
		}
	}
	slices.Sort(fields)
	return strings.Join(fields, " ")
}

func discoverNodes(path string) []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	paths := []string{path}
	if path == "" {
		paths = []string{"~/Library/Application Support/mihomo-party/work/config.yaml", "~/Library/Application Support/mihomo-party/work/config.yml", "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml", "~/.config/mihomo/config.yaml", "~/.config/clash/config.yaml"}
	}
	var nodes []string
	for _, name := range paths {
		if strings.HasPrefix(name, "~/") {
			name = filepath.Join(home, name[2:])
		}
		if !filepath.IsAbs(name) {
			continue
		}
		ext, err := policy.ExtractLocalNodes(name)
		if err != nil {
			continue
		}
		for _, host := range ext.ProxyDomains {
			if policy.ValidNodeDomain(host) {
				nodes = append(nodes, host)
			}
		}
		for _, s := range ext.ProxyIPv4s {
			if p, err := netip.ParsePrefix(s); err == nil && p.Bits() == 32 && policy.PublicNodeIP(p.Addr()) {
				nodes = append(nodes, p.Addr().String())
			}
		}
	}
	slices.Sort(nodes)
	return slices.Compact(nodes)
}

func (h *Host) InspectNode(ctx context.Context, o client.RecoveryOptions, discover bool) (client.RecoveryReport, client.Status, client.Whitelist) {
	r := client.RecoveryReport{Host: o.Node}
	if discover || (o.ObserveNodes && o.Node == "") {
		r.Nodes = discoverNodes(o.ConfigPath)
		r.ConfigFailed = len(r.Nodes) == 0
	}
	dialer := net.Dialer{Timeout: time.Second}
	if conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(o.Port))); err == nil {
		r.LocalProxy = true
		conn.Close()
	}
	st, err := h.Status(ctx)
	if err != nil {
		return r, client.Status{}, client.Whitelist{}
	}
	r.Paused = st.CanResume || st.State == "paused" || st.State == "pending" || st.ExternalTrial
	r.TrustedTUN = st.Verify != nil && len(st.Verify.TUNDevices) > 0
	r.RulesOK = st.State == "healthy" && st.Verify != nil && st.Verify.PFEnabled
	if r.Paused {
		return r, st, client.Whitelist{}
	}
	list, err := h.List(ctx)
	if err != nil {
		return r, st, client.Whitelist{}
	}
	r.ReaderOK = true
	r.Followed = list.FollowedNodes
	var addresses []string
	if o.Node == "" {
		if len(r.Nodes) > 0 {
			if data, err := h.run(ctx, "", "/usr/sbin/netstat", "-anv", "-p", "tcp"); err == nil {
				addresses, r.UpstreamWaiting = observedNodes(data, r.Nodes)
				r.Observed = len(addresses) > 0
			}
		}
	} else if ip, err := netip.ParseAddr(o.Node); err == nil && policy.PublicNodeIP(ip) {
		addresses = []string{ip.String()}
	} else if policy.ValidNodeDomain(o.Node) {
		addresses = policy.ResolveNode(ctx, o.Node, net.DefaultResolver.LookupNetIP)
		r.ResolutionFailed = len(addresses) == 0
	} else {
		r.InvalidNode = true
	}
	for _, a := range addresses {
		v, err := h.Explain(ctx, netip.MustParseAddr(a))
		if err != nil {
			r.ReaderOK = false
			break
		}
		if v.Mismatch {
			r.RulesOK = false
		}
		r.Results = append(r.Results, client.NodeCheck{IP: a, Decision: v.Decision})
	}
	return r, st, list
}

// Match only public IPv4 candidates from local proxy configuration. Other
// applications, loopback listeners and unrelated direct destinations must
// never become candidates for whitelist changes.
func observedNodes(data []byte, nodes []string) ([]string, bool) {
	known := map[string]bool{}
	for _, s := range nodes {
		if a, err := netip.ParseAddr(s); err == nil && policy.PublicNodeIP(a) {
			known[s] = true
		}
	}
	var waiting, active []string
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 11 || f[0] != "tcp4" {
			continue
		}
		name, _, ok := strings.Cut(f[10], ":")
		if !ok || (name != "mihomo" && name != "clash" && name != "verge-mihomo") {
			continue
		}
		idx := strings.LastIndexByte(f[4], '.')
		if idx < 1 || !known[f[4][:idx]] {
			continue
		}
		ip := f[4][:idx]
		switch f[5] {
		case "SYN_SENT":
			waiting = append(waiting, ip)
		case "ESTABLISHED":
			active = append(active, ip)
		}
	}
	var out []string
	for _, list := range [][]string{waiting, active} {
		for _, ip := range list {
			if !slices.Contains(out, ip) {
				out = append(out, ip)
			}
			if len(out) == 8 {
				return out, len(waiting) > 0 && len(active) == 0
			}
		}
	}
	return out, len(waiting) > 0 && len(active) == 0
}
