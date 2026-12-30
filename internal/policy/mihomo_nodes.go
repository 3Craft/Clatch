package policy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// MihomoExtractResult contains non-secret networking metadata extracted from a Mihomo / Clash Verge YAML config.
type MihomoExtractResult struct {
	ConfigPath    string              `json:"config_path"`
	ProxyCount    int                 `json:"proxy_count"`
	ProviderFiles []string            `json:"provider_files,omitempty"`
	ProxyIPv4s    []string            `json:"proxy_ipv4s"`
	ProxyDomains  []string            `json:"proxy_domains"`
	ServerNames   map[string][]string `json:"server_names,omitempty"`
	TUNMatchCIDRs []string            `json:"tun_match_cidrs,omitempty"`
	Nameservers   []string            `json:"nameservers,omitempty"`
}

// filterMihomoSections retains only the top-level YAML sections relevant to proxy/DNS/TUN extraction,
// skipping massive rules/rule-providers/proxy-groups blocks unless anchors or flow root maps are present.
func filterMihomoSections(data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] == '{' || bytes.Contains(data, []byte(" &")) || bytes.Contains(data, []byte("<<:")) {
		return data
	}
	var out bytes.Buffer
	out.Grow(min(len(data), 16384))
	keep := false
	for len(data) > 0 {
		lineEnd := bytes.IndexByte(data, '\n')
		var line []byte
		if lineEnd < 0 {
			line = data
			data = nil
		} else {
			line = data[:lineEnd+1]
			data = data[lineEnd+1:]
		}
		// Zero-indented sequence items ("- ...") belong to the current top-level key
		// (e.g. Clash Verge writes `proxies:\n- name: ...`).
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' && line[0] != '#' && line[0] != '\r' && line[0] != '\n' {
			if bytes.HasPrefix(line, []byte("---")) || bytes.HasPrefix(line, []byte("...")) {
				continue
			}
			if line[0] != '-' {
				keep = bytes.HasPrefix(line, []byte("proxies:")) ||
					bytes.HasPrefix(line, []byte("proxy-providers:")) ||
					bytes.HasPrefix(line, []byte("dns:")) ||
					bytes.HasPrefix(line, []byte("tun:"))
			}
		}
		if keep {
			out.Write(line)
		}
	}
	if out.Len() == 0 {
		return data
	}
	return out.Bytes()
}

// ExtractMihomoNodes parses a Mihomo / Clash Verge YAML file (and any local proxy-provider YAML files)
// and extracts proxy server IPv4s, proxy server domains, and TUN IPv4 ranges without inspecting or exposing credentials.
func ExtractMihomoNodes(path string) (MihomoExtractResult, error) {
	return extractNodes(path, os.ReadFile)
}

// ExtractLocalNodes keeps desktop discovery inside the selected directory.
// Provider URLs are never downloaded. Limit cumulative work for a manual read.
func ExtractLocalNodes(path string) (MihomoExtractResult, error) {
	return extractLocalNodes(path, nil)
}

func extractLocalNodes(path string, snapshot []byte) (MihomoExtractResult, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return MihomoExtractResult{}, err
	}
	defer root.Close()
	budget := int64(16 << 20)
	files := 64
	return extractNodes(path, func(file string) ([]byte, error) {
		files--
		name, err := filepath.Rel(filepath.Dir(path), file)
		if err != nil || !filepath.IsLocal(name) || files < 0 || budget <= 0 {
			return nil, os.ErrInvalid
		}
		if snapshot != nil && file == path {
			budget -= int64(len(snapshot))
			if budget < 0 {
				return nil, os.ErrInvalid
			}
			return snapshot, nil
		}
		info, err := root.Stat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > budget {
			return nil, os.ErrInvalid
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, budget+1))
		budget -= int64(len(data))
		if budget < 0 {
			return nil, os.ErrInvalid
		}
		return data, err
	})
}

func extractNodes(path string, read func(string) ([]byte, error)) (MihomoExtractResult, error) {
	data, err := read(path)
	if err != nil {
		return MihomoExtractResult{}, err
	}
	var doc struct {
		Proxies []struct {
			Name   string `yaml:"name"`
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
	filtered := filterMihomoSections(data)
	if len(filtered) > 0 {
		if err := yaml.NewDecoder(bytes.NewReader(filtered)).Decode(&doc); err != nil {
			return MihomoExtractResult{}, fmt.Errorf("parse mihomo YAML %s: %w", path, err)
		}
	}

	res := MihomoExtractResult{
		ConfigPath:   path,
		ProxyCount:   len(doc.Proxies),
		ProxyIPv4s:   make([]string, 0),
		ProxyDomains: make([]string, 0),
		ServerNames:  map[string][]string{},
	}

	seenIP := map[netip.Addr]bool{}
	var proxyPrefixes []netip.Prefix
	seenDomain := map[string]bool{}
	recordName := func(host, name string) {
		name = strings.TrimSpace(name)
		if name == "" || slices.Contains(res.ServerNames[host], name) {
			return
		}
		res.ServerNames[host] = append(res.ServerNames[host], name)
	}
	collectServer := func(raw, name string) {
		host := strings.TrimSpace(raw)
		if host == "" {
			return
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			if addr.Is4() && !FakeIPPool.Contains(addr) {
				if !seenIP[addr] {
					seenIP[addr] = true
					proxyPrefixes = append(proxyPrefixes, netip.PrefixFrom(addr, 32))
				}
				recordName(addr.String(), name)
			}
			return
		}
		lower := strings.ToLower(strings.TrimSuffix(host, "."))
		if lower != "" {
			if !seenDomain[lower] {
				seenDomain[lower] = true
				res.ProxyDomains = append(res.ProxyDomains, lower)
			}
			recordName(lower, name)
		}
	}

	for _, p := range doc.Proxies {
		collectServer(p.Server, p.Name)
	}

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
		provData, err := read(fullPath)
		if err != nil {
			continue
		}
		var provDoc struct {
			Proxies []struct {
				Name   string `yaml:"name"`
				Server string `yaml:"server"`
			} `yaml:"proxies"`
		}
		if yaml.NewDecoder(bytes.NewReader(provData)).Decode(&provDoc) == nil && len(provDoc.Proxies) > 0 {
			res.ProviderFiles = append(res.ProviderFiles, fullPath)
			res.ProxyCount += len(provDoc.Proxies)
			for _, item := range provDoc.Proxies {
				collectServer(item.Server, item.Name)
			}
		}
	}

	slices.Sort(res.ProviderFiles)
	slices.SortFunc(proxyPrefixes, comparePrefix)
	res.ProxyIPv4s = Strings(proxyPrefixes)
	slices.Sort(res.ProxyDomains)
	for host := range res.ServerNames {
		slices.Sort(res.ServerNames[host])
	}
	if len(res.ServerNames) == 0 {
		res.ServerNames = nil
	}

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

// LocalProxyNode is a non-secret server address extracted from a local proxy config.
type LocalProxyNode struct {
	Host  string
	Names []string
	IsIP  bool
}

// DiscoverLocalProxyNodes reads the first readable Clash / Mihomo YAML config
// in priority order and returns its config basename and deduplicated public
// IPv4 / domain servers.
func DiscoverLocalProxyNodes(paths []string) (string, []LocalProxyNode) {
	seenPath := map[string]bool{}
	for _, raw := range paths {
		p := filepath.Clean(strings.TrimSpace(raw))
		if !filepath.IsAbs(p) || seenPath[p] {
			continue
		}
		seenPath[p] = true
		ext, err := ExtractLocalNodes(p)
		if err != nil {
			continue
		}
		if nodes := localProxyNodes(ext); len(nodes) > 0 {
			return filepath.Base(p), nodes
		}
	}
	return "", nil
}

// LocalProxySnapshot parses the exact bytes verified against the client's
// manifest, applying the same directory and size limits to local providers.
func LocalProxySnapshot(path string, snapshot []byte) []LocalProxyNode {
	if len(snapshot) == 0 || !filepath.IsAbs(path) {
		return nil
	}
	ext, err := extractLocalNodes(path, snapshot)
	if err != nil {
		return nil
	}
	return localProxyNodes(ext)
}

func localProxyNodes(ext MihomoExtractResult) []LocalProxyNode {
	var nodes []LocalProxyNode
	for _, s := range ext.ProxyIPv4s {
		prefix, err := netip.ParsePrefix(s)
		if err != nil || prefix.Bits() != 32 || !PublicNodeIP(prefix.Addr()) {
			continue
		}
		host := prefix.Addr().String()
		nodes = append(nodes, LocalProxyNode{
			Host:  host,
			Names: slices.Clone(ext.ServerNames[host]),
			IsIP:  true,
		})
	}
	for _, host := range ext.ProxyDomains {
		if !ValidNodeDomain(host) {
			continue
		}
		nodes = append(nodes, LocalProxyNode{
			Host:  host,
			Names: slices.Clone(ext.ServerNames[host]),
		})
	}
	slices.SortFunc(nodes, func(a, b LocalProxyNode) int { return strings.Compare(a.Host, b.Host) })
	return nodes
}

// ResolveDomainsIPv4 resolves domain names concurrently to real public/routable IPv4 /32 CIDR entries.
func ResolveDomainsIPv4(ctx context.Context, domains []string, dnsServer string) (resolved []string, unresolved map[string]string) {
	unresolved = map[string]string{}
	if len(domains) == 0 {
		return nil, unresolved
	}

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

	workers := min(len(domains), 16)
	jobs := make(chan string, len(domains))
	for _, d := range domains {
		jobs <- d
	}
	close(jobs)

	var mu sync.Mutex
	seen := make(map[netip.Addr]bool, len(domains))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for domain := range jobs {
				lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				addrs, err := resolver.LookupNetIP(lookupCtx, "ip4", domain)
				cancel()
				if err != nil {
					mu.Lock()
					unresolved[domain] = err.Error()
					mu.Unlock()
					continue
				}
				foundReal := false
				sawFakeIP := false
				var local []netip.Addr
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
					local = append(local, addr)
				}
				mu.Lock()
				if !foundReal {
					if sawFakeIP {
						unresolved[domain] = fmt.Sprintf("resolved to Fake-IP (%s); pass --dns 223.5.5.5 to query real A records", FakeIPPool)
					} else {
						unresolved[domain] = "no usable IPv4 A records found"
					}
				} else {
					for _, addr := range local {
						if !seen[addr] {
							seen[addr] = true
							resolved = append(resolved, netip.PrefixFrom(addr, 32).String())
						}
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.Sort(resolved)
	return resolved, unresolved
}
