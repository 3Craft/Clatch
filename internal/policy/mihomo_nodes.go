package policy

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// MihomoExtractResult contains non-secret networking metadata extracted from a Mihomo / Clash Verge YAML config.
type MihomoExtractResult struct {
	ConfigPath     string   `json:"config_path"`
	ProxyCount     int      `json:"proxy_count"`
	ProviderFiles  []string `json:"provider_files,omitempty"`
	ProxyIPv4s     []string `json:"proxy_ipv4s"`
	ProxyDomains   []string `json:"proxy_domains"`
	TUNMatchCIDRs  []string `json:"tun_match_cidrs,omitempty"`
	Nameservers    []string `json:"nameservers,omitempty"`
}

// ExtractMihomoNodes parses a Mihomo / Clash Verge YAML file (and any local proxy-provider YAML files)
// and extracts proxy server IPv4s, proxy server domains, and TUN IPv4 ranges without inspecting or exposing credentials.
func ExtractMihomoNodes(path string) (MihomoExtractResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return MihomoExtractResult{}, err
	}
	var doc struct {
		Proxies []struct {
			Server string `yaml:"server"`
		} `yaml:"proxies"`
		ProxyProviders map[string]struct {
			Path string `yaml:"path"`
		} `yaml:"proxy-providers"`
		DNS struct {
			FakeIPRange string   `yaml:"fake-ip-range"`
			Nameserver  []string `yaml:"nameserver"`
			DefaultNS   []string `yaml:"default-nameserver"`
		} `yaml:"dns"`
		TUN struct {
			Inet4Address any `yaml:"inet4-address"`
		} `yaml:"tun"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&doc); err != nil {
		return MihomoExtractResult{}, fmt.Errorf("parse mihomo YAML %s: %w", path, err)
	}

	res := MihomoExtractResult{
		ConfigPath:   path,
		ProxyCount:   len(doc.Proxies),
		ProxyIPv4s:   make([]string, 0),
		ProxyDomains: make([]string, 0),
	}

	seenIP := map[netip.Addr]bool{}
	var proxyPrefixes []netip.Prefix
	seenDomain := map[string]bool{}
	collectServer := func(raw string) {
		host := strings.TrimSpace(raw)
		if host == "" {
			return
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			if addr.Is4() && !seenIP[addr] && !FakeIPPool.Contains(addr) {
				seenIP[addr] = true
				proxyPrefixes = append(proxyPrefixes, netip.PrefixFrom(addr, 32))
			}
			return
		}
		lower := strings.ToLower(strings.TrimSuffix(host, "."))
		if lower != "" && !seenDomain[lower] {
			seenDomain[lower] = true
			res.ProxyDomains = append(res.ProxyDomains, lower)
		}
	}

	for _, p := range doc.Proxies {
		collectServer(p.Server)
	}

	// Also inspect local proxy-providers files relative to the Mihomo config directory.
	baseDir := filepath.Dir(path)
	for _, prov := range doc.ProxyProviders {
		p := strings.TrimSpace(prov.Path)
		if p == "" {
			continue
		}
		fullPath := p
		if !filepath.IsAbs(fullPath) {
			fullPath = filepath.Join(baseDir, fullPath)
		}
		provData, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		var provDoc struct {
			Proxies []struct {
				Server string `yaml:"server"`
			} `yaml:"proxies"`
		}
		if yaml.NewDecoder(bytes.NewReader(provData)).Decode(&provDoc) == nil && len(provDoc.Proxies) > 0 {
			res.ProviderFiles = append(res.ProviderFiles, fullPath)
			res.ProxyCount += len(provDoc.Proxies)
			for _, item := range provDoc.Proxies {
				collectServer(item.Server)
			}
		}
	}

	slices.Sort(res.ProviderFiles)
	slices.SortFunc(proxyPrefixes, comparePrefix)
	res.ProxyIPv4s = Strings(proxyPrefixes)
	slices.Sort(res.ProxyDomains)

	// Extract plain IPv4 DNS nameservers (helpful as fallback resolvers to bypass Fake-IP).
	seenNS := map[string]bool{}
	for _, rawNS := range append(doc.DNS.DefaultNS, doc.DNS.Nameserver...) {
		ns := strings.TrimSpace(rawNS)
		if addr, err := netip.ParseAddr(ns); err == nil && addr.Is4() && !FakeIPPool.Contains(addr) {
			ep := netip.AddrPortFrom(addr, 53).String()
			if !seenNS[ep] {
				seenNS[ep] = true
				res.Nameservers = append(res.Nameservers, ep)
			}
		} else if ap, err := netip.ParseAddrPort(ns); err == nil && ap.Addr().Is4() && !FakeIPPool.Contains(ap.Addr()) {
			ep := ap.String()
			if !seenNS[ep] {
				seenNS[ep] = true
				res.Nameservers = append(res.Nameservers, ep)
			}
		}
	}

	var tunCandidates []string
	switch v := doc.TUN.Inet4Address.(type) {
	case string:
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			tunCandidates = append(tunCandidates, trimmed)
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				tunCandidates = append(tunCandidates, strings.TrimSpace(s))
			}
		}
	}
	if trimmed := strings.TrimSpace(doc.DNS.FakeIPRange); trimmed != "" {
		tunCandidates = append(tunCandidates, trimmed)
	}
	if len(tunCandidates) > 0 {
		var tunPrefixes []netip.Prefix
		for _, raw := range tunCandidates {
			p, err := netip.ParsePrefix(raw)
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
				continue
			}
			tunPrefixes = append(tunPrefixes, p.Masked())
		}
		slices.SortFunc(tunPrefixes, comparePrefix)
		tunPrefixes = slices.Compact(tunPrefixes)
		res.TUNMatchCIDRs = Strings(tunPrefixes)
	}
	return res, nil
}

// ResolveDomainsIPv4 resolves domain names to real public/routable IPv4 /32 CIDR entries.
// When dnsServer is non-empty (e.g. "223.5.5.5" or "223.5.5.5:53"), it queries that UDP DNS
// server directly to bypass Mihomo Fake-IP interception. Fake-IP (198.18.0.0/15) and loopback
// responses are rejected and recorded in unresolved.
func ResolveDomainsIPv4(ctx context.Context, domains []string, dnsServer string) (resolved []string, unresolved map[string]string) {
	unresolved = map[string]string{}
	seen := map[netip.Addr]bool{}

	resolver := net.DefaultResolver
	if dnsServer != "" {
		endpoint := dnsServer
		if !strings.Contains(endpoint, ":") {
			endpoint += ":53"
		}
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(dCtx, "udp4", endpoint)
			},
		}
	}

	for _, domain := range domains {
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		addrs, err := resolver.LookupNetIP(lookupCtx, "ip4", domain)
		cancel()
		if err != nil {
			unresolved[domain] = err.Error()
			continue
		}
		foundReal := false
		sawFakeIP := false
		for _, addr := range addrs {
			addr = addr.Unmap()
			if !addr.Is4() {
				continue
			}
			if FakeIPPool.Contains(addr) {
				sawFakeIP = true
				continue
			}
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
				continue
			}
			foundReal = true
			if !seen[addr] {
				seen[addr] = true
				resolved = append(resolved, netip.PrefixFrom(addr, 32).String())
			}
		}
		if !foundReal {
			if sawFakeIP {
				unresolved[domain] = fmt.Sprintf("resolved to Fake-IP (%s); pass --dns 223.5.5.5 to query real A records", FakeIPPool)
			} else {
				unresolved[domain] = "no usable IPv4 A records found"
			}
		}
	}
	slices.Sort(resolved)
	return resolved, unresolved
}
