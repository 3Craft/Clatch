package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"clatch-gateway/internal/system"
)

// Dynamic addresses have separate ownership. Never subtract a rotated /32 from
// the static list, which may contain the same address or a covering GeoIP CIDR.
const nodeKey = "macos_followed_nodes"

type NodeBindings map[string][]string

func ValidNodeDomain(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || strings.HasSuffix(name, ".local") {
		return false
	}
	labels := strings.Split(name, ".")
	for _, s := range labels {
		if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return false
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return last[0] >= 'a' && last[0] <= 'z'
}

func PublicNodeIP(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || FakeIPPool.Contains(ip) {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}

func readNodes(src Source) (NodeBindings, error) {
	nodes := NodeBindings{}
	if value, ok := src.Metadata[nodeKey]; ok {
		raw, err := json.Marshal(value)
		if err != nil || json.Unmarshal(raw, &nodes) != nil || nodes == nil || len(nodes) > 16 {
			return nil, errors.New("invalid node bindings")
		}
		for host, ips := range nodes {
			if !ValidNodeDomain(host) || len(ips) > 8 {
				return nil, errors.New("invalid node binding")
			}
			for _, s := range ips {
				ip, err := netip.ParseAddr(s)
				if err != nil || !PublicNodeIP(ip) {
					return nil, errors.New("invalid node IP")
				}
			}
		}
	}
	return nodes, nil
}

func (b NodeBindings) effective(base []netip.Prefix) ([]netip.Prefix, error) {
	if len(b) == 0 {
		return base, nil
	}
	prefixes := slices.Clone(base)
	for _, ips := range b {
		for _, raw := range ips {
			ip, err := netip.ParseAddr(raw)
			if err != nil || !PublicNodeIP(ip) {
				return nil, errors.New("invalid node IP")
			}
			prefixes = append(prefixes, netip.PrefixFrom(ip, 32))
		}
	}
	return finalizePrefixes(prefixes)
}

type NodeLookup func(context.Context, string, string) ([]netip.Addr, error)

// Reject the whole answer on a fake, nonpublic or unexpectedly large response.
// An absolute name prevents resolver search domains from changing the target.
func ResolveNode(ctx context.Context, host string, lookup NodeLookup) []string {
	if !ValidNodeDomain(host) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := lookup(ctx, "ip4", host+".")
	if err != nil || len(addrs) > 8 {
		return nil
	}
	var ips []string
	for _, addr := range addrs {
		if !PublicNodeIP(addr.Unmap()) {
			return nil
		}
		ips = append(ips, addr.Unmap().String())
	}
	slices.Sort(ips)
	return slices.Compact(ips)
}

// Only resolve individually approved names. This function runs outside the
// policy lock and never writes. An unresolved node has no dynamic allowance.
func ResolveFollowed(ctx context.Context, b NodeBindings) NodeBindings {
	return ResolveNodes(ctx, b, net.DefaultResolver.LookupNetIP)
}

// ResolveNodes uses the same public-address validation for a one-time
// desktop preview and a background refresh, with independent resolvers.
func ResolveNodes(ctx context.Context, b NodeBindings, lookup NodeLookup) NodeBindings {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	out := NodeBindings{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for host := range b {
		wg.Go(func() {
			ips := ResolveNode(ctx, host, lookup)
			mu.Lock()
			out[host] = ips
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

// ChangeNodes uses the same lock as static whitelist and GeoIP edits. Refresh
// intersects the current approvals with the DNS snapshot to prevent resurrection.
func ChangeNodes(cfg LoadedConfig, action, host string, answers NodeBindings, apply bool, reload LiveReloadFunc) (DirectWhitelistResult, error) {
	var res DirectWhitelistResult
	if cfg.Mode != ModeMacOS || cfg.MacOS == nil || apply && reload == nil {
		return res, errors.New("node sync requires a macOS policy and live reload when applying")
	}
	path := cfg.MacOS.Policy
	change := func() error {
		before, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src, err := decodeSourceBytes(before)
		if err != nil {
			return err
		}
		nodes, err := readNodes(src)
		if err != nil {
			return err
		}
		prev := maps.Clone(nodes)
		old, err := nodes.effective(src.Prefixes)
		if err != nil {
			return err
		}
		switch action {
		case "follow":
			if !ValidNodeDomain(host) || len(answers[host]) == 0 {
				return errors.New("node requires a domain with a public IPv4 answer")
			}
			nodes[host] = answers[host]
		case "unfollow":
			if _, ok := nodes[host]; !ok {
				return errors.New("domain is not followed")
			}
			delete(nodes, host)
		case "sync":
			for h, ips := range answers {
				if _, ok := nodes[h]; ok {
					nodes[h] = ips
				}
			}
		default:
			return errors.New("unsupported node operation")
		}
		src.Metadata[nodeKey] = nodes
		if len(nodes) == 0 {
			delete(src.Metadata, nodeKey)
		}
		if _, err := readNodes(src); err != nil {
			return err
		}
		next, err := nodes.effective(src.Prefixes)
		if err != nil {
			return err
		}
		added, removed := diffPrefixes(old, next)
		res = DirectWhitelistResult{Action: action, Config: cfg.Path, Policy: path, Networks: src.Networks, TotalNetworks: len(next), Added: added, Removed: removed, FollowedNodes: nodes}
		if !apply {
			if action == "unfollow" {
				after, err := sourceGrants(path, src, nodes)
				if err != nil {
					return err
				}
				res.Impact, err = PreviewRevocation(prev[host], after)
				return err
			}
			return nil
		}
		// Compare canonical metadata, including ownership changes hidden by a static prefix.
		if prev.Equal(nodes) {
			res.Unchanged = true
			return nil
		}
		if err := system.WriteJSONAtomic(path, src, 0600); err != nil {
			return err
		}
		receipt, err := reload(cfg.Path)
		if err != nil {
			if restore := system.WriteAtomic(path, before, 0600); restore != nil {
				return errors.Join(err, restore)
			}
			_, rollback := reload(cfg.Path)
			return errors.Join(fmt.Errorf("node update rolled back: %w", err), rollback)
		}
		res.Applied = true
		res.Reload = &receipt
		return nil
	}
	if !apply {
		err := change()
		return res, err
	}
	err := system.WithLock(path+".lock", change)
	return res, err
}

func (b NodeBindings) Equal(other NodeBindings) bool {
	if len(b) != len(other) {
		return false
	}
	for h, a := range b {
		if v, ok := other[h]; !ok || !slices.Equal(a, v) {
			return false
		}
	}
	return true
}
