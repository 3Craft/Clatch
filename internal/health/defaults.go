package health

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/policy"
)

const (
	// DefaultDirectURL is the default direct HTTPS probe URL.
	DefaultDirectURL = "https://www.baidu.com/"
	// DefaultProxyURL is the default proxy exit-IP probe URL.
	DefaultProxyURL = "https://ip.fm/myip"
)

// DefaultDNSProbes returns the default DNS health probe targets.
func DefaultDNSProbes() []DNSProbe {
	return []DNSProbe{
		{Domain: "www.baidu.com", Type: "A"},
		{Domain: "www.qq.com", Type: "A"},
		{Domain: "ip.fm", Type: "A"},
		{Domain: "www.google.com", Type: "A"},
		{Domain: "www.google.com", Type: "AAAA"},
	}
}

// DNSProbe configures a single domain + record type probe in health.json.
type DNSProbe struct {
	Domain string `json:"domain"`
	Type   string `json:"type"` // "A" or "AAAA"
}

type Defaults struct {
	DNS           string       `json:"dns,omitempty"`
	ExpectedExits []netip.Addr `json:"expected_exits,omitempty"`
	Conntrack     bool         `json:"conntrack,omitempty"`
	EmptyAAAA     bool         `json:"expect_empty_aaaa,omitempty"`
	DirectURL     string       `json:"direct_url,omitempty"`
	ProxyURL      string       `json:"proxy_url,omitempty"`
	DNSProbes     []DNSProbe   `json:"dns_probes,omitempty"`
}

func ReadDefaults(config string) (Defaults, error) {
	var defaults Defaults
	path := filepath.Join(filepath.Dir(config), "health.json")
	if err := policy.ReadJSONFile(path, &defaults, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaults, nil
		}
		return defaults, err
	}
	for _, address := range defaults.ExpectedExits {
		if !address.Is4() {
			return defaults, fmt.Errorf("%s: expected_exits must contain IPv4 addresses", path)
		}
	}
	if defaults.DNS != "" {
		if _, err := ParseResolver(defaults.DNS); err != nil {
			return defaults, fmt.Errorf("%s: %w", path, err)
		}
	}
	for _, item := range []struct{ field, raw string }{
		{"direct_url", defaults.DirectURL},
		{"proxy_url", defaults.ProxyURL},
	} {
		if item.raw == "" {
			continue
		}
		parsed, err := url.Parse(item.raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return defaults, fmt.Errorf("%s: %s must be an http or https URL", path, item.field)
		}
	}
	for i := range defaults.DNSProbes {
		probe := &defaults.DNSProbes[i]
		probe.Domain = strings.TrimSpace(probe.Domain)
		probe.Type = strings.ToUpper(strings.TrimSpace(probe.Type))
		if probe.Domain == "" || (probe.Type != "A" && probe.Type != "AAAA") {
			return defaults, fmt.Errorf("%s: dns_probes[%d] requires a non-empty domain and type A or AAAA", path, i)
		}
	}
	return defaults, nil
}

func ParseResolver(value string) (netip.AddrPort, error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil {
		ip, err := netip.ParseAddr(value)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("invalid DNS endpoint %q", value)
		}
		address = netip.AddrPortFrom(ip, 53)
	}
	if !address.Addr().Is4() || address.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("health requires an IPv4 DNS endpoint")
	}
	return address, nil
}

// ProbeADomainsForConfig returns the IPv4 (A record) DNS probe FQDNs configured in
// health.json alongside configPath, falling back to fallback when none are configured.
func ProbeADomainsForConfig(configPath string, fallback []string) []string {
	if configPath != "" {
		if defaults, err := ReadDefaults(configPath); err == nil && len(defaults.DNSProbes) > 0 {
			var domains []string
			for _, p := range defaults.DNSProbes {
				if strings.EqualFold(p.Type, "A") && p.Domain != "" {
					fqdn := p.Domain
					if !strings.HasSuffix(fqdn, ".") {
						fqdn += "."
					}
					domains = append(domains, fqdn)
				}
			}
			if len(domains) > 0 {
				return domains
			}
		}
	}
	return fallback
}

func LocalResolver(config policy.Config) netip.AddrPort {
	var address netip.Addr
	for _, prefix := range config.LocalPrefixes {
		if prefix.Addr().Is4() {
			if address.IsValid() {
				return netip.AddrPort{}
			}
			address = prefix.Addr()
		}
	}
	if address.IsValid() {
		return netip.AddrPortFrom(address, 53)
	}
	return netip.AddrPort{}
}
