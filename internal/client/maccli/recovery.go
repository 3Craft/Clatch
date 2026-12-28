package maccli

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
)

var (
	_ client.RecoveryHost         = (*Host)(nil)
	_ client.LocalProxyDiscoverer = (*Host)(nil)
)

func (*Host) ValidNodeDomain(name string) bool { return policy.ValidNodeDomain(name) }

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

func (h *Host) hasDefaultRoute(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	data, err := h.run(ctx, "", "/sbin/route", "-n", "get", "default")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && (f[0] == "gateway:" || f[0] == "interface:") {
			return true
		}
	}
	return false
}

var commonClashConfigPaths = []string{
	"~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
	"~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml",
	"~/Library/Application Support/mihomo-party/work/config.yaml",
	"~/Library/Application Support/mihomo-party/work/config.yml",
	"~/Library/Application Support/sparkle/work/config.yaml",
	"~/Library/Application Support/sparkle/work/config.yml",
	"~/Library/Application Support/clash-nyanpasu/clash-config.yaml",
	"~/Library/Application Support/clash-nyanpasu/config.yaml",
	"~/Library/Application Support/com.follow.clash/config.yaml",
	"~/.config/clash.meta/config.yaml",
	"~/.config/mihomo/config.yaml",
	"~/.config/clash/config.yaml",
}

var clashVergeMacConfigPaths = []string{
	"~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
	"~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml",
}

func (h *Host) DiscoverLocalNodes(ctx context.Context) client.LocalProxyReport {
	var paths []string
	if data, err := h.run(ctx, "", "/bin/ps", "-u", strconv.Itoa(os.Getuid()), "-ww", "-o", "args="); err == nil {
		for _, p := range processClashConfigPaths(data) {
			if strings.Contains(strings.ToLower(p), "clash-verge") {
				paths = append(paths, p)
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, p := range clashVergeMacConfigPaths {
			if strings.HasPrefix(p, "~/") {
				p = filepath.Join(home, p[2:])
			}
			paths = append(paths, p)
		}
	}
	config, discovered := policy.DiscoverLocalProxyNodes(paths)
	if len(discovered) == 0 {
		return client.LocalProxyReport{}
	}
	nodes := make([]client.LocalProxyNode, len(discovered))
	for i, n := range discovered {
		nodes[i] = client.LocalProxyNode{Host: n.Host, Names: n.Names, IsIP: n.IsIP}
	}
	return client.LocalProxyReport{Source: "Clash Verge", Config: config, Nodes: nodes}
}

func (h *Host) discoverNodes(ctx context.Context) []string {
	var paths []string
	if data, err := h.run(ctx, "", "/bin/ps", "-u", strconv.Itoa(os.Getuid()), "-ww", "-o", "args="); err == nil {
		paths = append(paths, processClashConfigPaths(data)...)
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, p := range commonClashConfigPaths {
			if strings.HasPrefix(p, "~/") {
				p = filepath.Join(home, p[2:])
			}
			paths = append(paths, p)
		}
	}
	return extractNodesFromPaths(paths)
}

func extractNodesFromPaths(paths []string) []string {
	seenPath := map[string]bool{}
	var nodes []string
	for _, name := range paths {
		name = filepath.Clean(strings.TrimSpace(name))
		if !filepath.IsAbs(name) || seenPath[name] {
			continue
		}
		seenPath[name] = true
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

// processClashConfigPaths inspects current-user process command lines to find
// active Mihomo / Clash configuration files passed via -f/--config or -d/--directory.
func processClashConfigPaths(psOutput []byte) []string {
	var paths []string
	for line := range strings.SplitSeq(string(psOutput), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		args, ok := splitClashArgs(line)
		if !ok {
			continue
		}
		cfg, dir := extractClashFlags(args)
		if cfg != "" {
			if !path.IsAbs(cfg) && dir != "" && path.IsAbs(dir) {
				cfg = path.Join(dir, cfg)
			}
			if path.IsAbs(cfg) {
				paths = append(paths, path.Clean(cfg))
			}
		}
		if dir != "" && path.IsAbs(dir) {
			for _, name := range []string{"clash-verge.yaml", "config.yaml", "config.yml"} {
				paths = append(paths, path.Join(dir, name))
			}
		}
	}
	return paths
}

func isClashExecutable(name string) bool {
	base := strings.ToLower(path.Base(strings.TrimSpace(name)))
	switch base {
	case "verge-mihomo", "mihomo", "clash-meta", "clash.meta", "clash", "clashx-meta", "clashx":
		return true
	default:
		return strings.HasPrefix(base, "mihomo-") || strings.HasPrefix(base, "verge-mihomo-")
	}
}

// splitClashArgs splits a ps args line into the executable and trailing flag string,
// preserving spaces inside macOS application paths such as "Application Support".
func splitClashArgs(line string) (string, bool) {
	// Find the first flag boundary (" -") after the executable path.
	idx := strings.Index(line, " -")
	exe := line
	rest := ""
	if idx >= 0 {
		exe = line[:idx]
		rest = line[idx+1:]
	}
	if !isClashExecutable(exe) {
		return "", false
	}
	return rest, true
}

func extractClashFlags(rest string) (cfg, dir string) {
	if rest == "" {
		return "", ""
	}
	// Parse tokens while rejoining path fragments that contain spaces until the next flag.
	// Recognizes -f / --config and -d / --directory (both space-separated and = separated).
	fields := strings.Fields(rest)
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		switch {
		case tok == "-f" || tok == "--config":
			val, next := consumeFlagValue(fields, i+1)
			if val != "" {
				cfg = val
			}
			i = next - 1
		case strings.HasPrefix(tok, "-f="):
			val, next := consumeJoinedValue(tok[3:], fields, i+1)
			if val != "" {
				cfg = val
			}
			i = next - 1
		case strings.HasPrefix(tok, "--config="):
			val, next := consumeJoinedValue(tok[9:], fields, i+1)
			if val != "" {
				cfg = val
			}
			i = next - 1
		case tok == "-d" || tok == "--directory":
			val, next := consumeFlagValue(fields, i+1)
			if val != "" {
				dir = val
			}
			i = next - 1
		case strings.HasPrefix(tok, "-d="):
			val, next := consumeJoinedValue(tok[3:], fields, i+1)
			if val != "" {
				dir = val
			}
			i = next - 1
		case strings.HasPrefix(tok, "--directory="):
			val, next := consumeJoinedValue(tok[12:], fields, i+1)
			if val != "" {
				dir = val
			}
			i = next - 1
		}
	}
	return cfg, dir
}

func consumeFlagValue(fields []string, start int) (string, int) {
	if start >= len(fields) || strings.HasPrefix(fields[start], "-") {
		return "", start
	}
	end := start + 1
	for end < len(fields) && !strings.HasPrefix(fields[end], "-") {
		end++
	}
	return strings.Trim(strings.Join(fields[start:end], " "), `"'`), end
}

func consumeJoinedValue(first string, fields []string, start int) (string, int) {
	end := start
	for end < len(fields) && !strings.HasPrefix(fields[end], "-") {
		end++
	}
	parts := append([]string{first}, fields[start:end]...)
	return strings.Trim(strings.Join(parts, " "), `"'`), end
}

func (h *Host) InspectNode(ctx context.Context, node string, discover bool) (client.RecoveryReport, client.Status, client.Whitelist) {
	r := client.RecoveryReport{Host: node, Network: h.hasDefaultRoute(ctx)}
	if discover {
		r.Nodes = h.discoverNodes(ctx)
		r.ConfigFailed = len(r.Nodes) == 0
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
	if node != "" {
		if ip, err := netip.ParseAddr(node); err == nil && policy.PublicNodeIP(ip) {
			addresses = []string{ip.String()}
		} else if policy.ValidNodeDomain(node) {
			addresses = policy.ResolveNode(ctx, node, net.DefaultResolver.LookupNetIP)
			r.ResolutionFailed = len(addresses) == 0
		} else {
			r.InvalidNode = true
		}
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
