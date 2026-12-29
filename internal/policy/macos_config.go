package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"

	"clatch-gateway/internal/identity"
)

const (
	DefaultMacOSAnchor     = identity.Guard
	DefaultMacOSStateDir   = "/var/db/clatch"
	DefaultMacOSPFFilesDir = DefaultConfigDir
	DefaultMacOSMainPF     = DefaultMacOSPFFilesDir + "/pf.conf"
	DefaultMacOSAnchorFile = DefaultMacOSPFFilesDir + "/pf-guard.conf"
	DefaultMacOSTableFile  = DefaultMacOSPFFilesDir + "/pf-direct4.table"
)

var (
	pfAnchorName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	darwinTUN    = regexp.MustCompile(`^utun[0-9]{1,4}$`)
)

// MacOSTUNConfig describes how Clatch identifies the trusted proxy TUN interface on macOS.
type MacOSTUNConfig struct {
	Device     string   `json:"device,omitempty"`
	MatchCIDRs []string `json:"match_cidrs,omitempty"`
}

// MacOSDNSUpstream permits a single IPv4 DNS endpoint through the host guard.
type MacOSDNSUpstream struct {
	Address  netip.Addr `json:"address"`
	Protocol string     `json:"protocol"`
	Port     uint16     `json:"port"`
}

// MacOSConfig describes a macOS host fail-closed PF egress guard configuration.
type MacOSConfig struct {
	Schema       int                `json:"schema"`
	Platform     string             `json:"platform"`
	Policy       string             `json:"policy"`
	Anchor       string             `json:"anchor,omitempty"`
	StateDir     string             `json:"state_dir,omitempty"`
	MainPF       string             `json:"main_pf,omitempty"`
	AnchorFile   string             `json:"anchor_file,omitempty"`
	TableFile    string             `json:"table_file,omitempty"`
	TUN          MacOSTUNConfig     `json:"tun"`
	AllowLAN     *bool              `json:"allow_lan,omitempty"`
	LAN          []string           `json:"lan,omitempty"`
	BlockLANDNS  *bool              `json:"block_lan_dns,omitempty"`
	DNSUpstreams []MacOSDNSUpstream `json:"dns_upstreams,omitempty"`
	AllowDHCP    *bool              `json:"allow_dhcp,omitempty"`
	AllowAWDL    bool               `json:"allow_awdl,omitempty"`
	PublicIPv6   bool               `json:"public_ipv6"`
	LogDenied    *bool              `json:"log_denied,omitempty"`
	ProxyConfig  string             `json:"proxy_config,omitempty"`

	FollowedNodes NodeBindings `json:"-"`
	direct        []netip.Prefix
	lan           []netip.Prefix
	tunMatch      []netip.Prefix
}

// DefaultMacOSLAN returns the standard RFC1918 IPv4 LAN ranges used by default on macOS hosts.
func DefaultMacOSLAN() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
}

// DefaultMacOSTUNMatchCIDRs returns the standard Mihomo / Clash Verge TUN CIDR range.
func DefaultMacOSTUNMatchCIDRs() []string {
	return []string{FakeIPPool.String()}
}

// ReadMacOSConfig parses and validates a macOS host PF guard configuration JSON file.
func ReadMacOSConfig(path string) (MacOSConfig, error) {
	var config MacOSConfig
	if err := readJSON(path, &config, true); err != nil {
		return config, err
	}
	if err := config.Validate(); err != nil {
		return config, err
	}
	return config, nil
}

// ValidMacOSAnchor reports whether anchor names a single, non-wildcard PF anchor.
func ValidMacOSAnchor(anchor string) bool {
	return pfAnchorName.MatchString(anchor)
}

// Validate normalizes defaults and validates all fields of a MacOSConfig, including its policy file.
func (c *MacOSConfig) Validate() error {
	if c.Schema != 1 || c.Platform != "macos" {
		return fmt.Errorf("macOS host config requires schema=1 and platform=\"macos\"")
	}
	if c.PublicIPv6 {
		return fmt.Errorf("macOS host guard requires public_ipv6=false (IPv4-only egress)")
	}
	if !filePath(c.Policy) {
		return fmt.Errorf("macOS host config requires a canonical absolute policy path")
	}
	if c.Anchor == "" {
		// Schema 1 allowed an omitted anchor. Existing hosts must continue
		// to use the original PF rules until explicitly migrated.
		c.Anchor = identity.LegacyGuard
	}
	if !ValidMacOSAnchor(c.Anchor) {
		return fmt.Errorf("invalid PF anchor name %q", c.Anchor)
	}
	for _, field := range []struct {
		name string
		ptr  *string
		def  string
	}{
		{"state_dir", &c.StateDir, DefaultMacOSStateDir},
		{"main_pf", &c.MainPF, DefaultMacOSMainPF},
		{"anchor_file", &c.AnchorFile, DefaultMacOSAnchorFile},
		{"table_file", &c.TableFile, DefaultMacOSTableFile},
	} {
		if *field.ptr == "" {
			*field.ptr = field.def
		}
		if !filePath(*field.ptr) {
			return fmt.Errorf("%s must be a canonical absolute path", field.name)
		}
	}
	if c.ProxyConfig != "" && !filePath(c.ProxyConfig) {
		return fmt.Errorf("proxy_config must be a canonical absolute path")
	}
	for i, upstream := range c.DNSUpstreams {
		if !upstream.Address.Is4() || !upstream.Address.IsGlobalUnicast() {
			return fmt.Errorf("dns_upstreams[%d].address must be an IPv4 unicast address", i)
		}
		if upstream.Protocol != "tcp" && upstream.Protocol != "udp" {
			return fmt.Errorf("dns_upstreams[%d].protocol must be tcp or udp", i)
		}
		if upstream.Port == 0 {
			return fmt.Errorf("dns_upstreams[%d].port must be between 1 and 65535", i)
		}
	}

	if c.TUN.Device != "" && !darwinTUN.MatchString(c.TUN.Device) {
		return fmt.Errorf("invalid macOS TUN device %q (expected utunN)", c.TUN.Device)
	}
	if c.TUN.Device == "" && len(c.TUN.MatchCIDRs) == 0 {
		c.TUN.MatchCIDRs = DefaultMacOSTUNMatchCIDRs()
	}
	if len(c.TUN.MatchCIDRs) > 0 {
		tunPrefixes, err := Parse(c.TUN.MatchCIDRs)
		if err != nil {
			return fmt.Errorf("invalid tun.match_cidrs: %w", err)
		}
		if !HasIPv4(tunPrefixes) {
			return fmt.Errorf("tun.match_cidrs requires at least one IPv4 prefix")
		}
		c.tunMatch = tunPrefixes
	}

	if c.AllowLANEnabled() {
		lanRaw := c.LAN
		if len(lanRaw) == 0 {
			lanRaw = DefaultMacOSLAN()
		}
		lanPrefixes, err := Parse(lanRaw)
		if err != nil {
			return fmt.Errorf("invalid lan prefixes: %w", err)
		}
		if !HasIPv4(lanPrefixes) {
			return fmt.Errorf("allow_lan requires at least one IPv4 prefix")
		}
		c.LAN = Strings(lanPrefixes)
		c.lan = lanPrefixes
	} else if len(c.LAN) > 0 {
		lanPrefixes, err := Parse(c.LAN)
		if err != nil {
			return fmt.Errorf("invalid lan prefixes: %w", err)
		}
		c.LAN = Strings(lanPrefixes)
		c.lan = lanPrefixes
	}

	source, err := ReadSource(c.Policy)
	if err != nil {
		return err
	}
	c.FollowedNodes, err = readNodes(source)
	if err != nil {
		return err
	}
	c.direct, err = c.FollowedNodes.effective(source.Prefixes)
	if err != nil {
		return err
	}
	if !HasIPv4(c.direct) {
		return fmt.Errorf("macOS host guard requires at least one approved IPv4 direct destination")
	}
	return nil
}

// AllowLANEnabled returns whether private LAN access is enabled (defaults to true).
func (c MacOSConfig) AllowLANEnabled() bool {
	return c.AllowLAN == nil || *c.AllowLAN
}

// BlockLANDNSEnabled returns whether TCP/UDP 53 and 853 to LAN addresses are blocked (defaults to true).
func (c MacOSConfig) BlockLANDNSEnabled() bool {
	return c.BlockLANDNS == nil || *c.BlockLANDNS
}

// AllowDHCPEnabled returns whether DHCPv4 client traffic is allowed (defaults to true).
func (c MacOSConfig) AllowDHCPEnabled() bool {
	return c.AllowDHCP == nil || *c.AllowDHCP
}

// LogDeniedEnabled returns whether denied egress rules emit pflog entries (defaults to true).
func (c MacOSConfig) LogDeniedEnabled() bool {
	return c.LogDenied == nil || *c.LogDenied
}

// HasDirectIPv4 reports whether at least one approved IPv4 direct prefix is loaded without cloning.
func (c MacOSConfig) HasDirectIPv4() bool {
	return HasIPv4(c.direct)
}

// DirectCount returns the number of loaded direct prefixes without cloning.
func (c MacOSConfig) DirectCount() int {
	return len(c.direct)
}

// DirectPrefixes returns the canonical direct IPv4 prefixes loaded from the policy file.
func (c MacOSConfig) DirectPrefixes() []netip.Prefix {
	return slices.Clone(c.direct)
}

// LANPrefixes returns the canonical LAN IPv4 prefixes.
func (c MacOSConfig) LANPrefixes() []netip.Prefix {
	return slices.Clone(c.lan)
}

// TUNMatchPrefixes returns the canonical IPv4 prefixes used to auto-detect proxy utun interfaces.
func (c MacOSConfig) TUNMatchPrefixes() []netip.Prefix {
	return slices.Clone(c.tunMatch)
}

// PolicyEntries builds the LPM policy rule set used by `clatch explain`.
func (c MacOSConfig) PolicyEntries() RuleSet {
	return BuildDirectAndLANEntries(c.direct, c.lan, c.AllowLANEnabled())
}

// BuildDirectAndLANEntries builds an LPM policy rule set from direct and optional LAN IPv4 prefixes.
func BuildDirectAndLANEntries(direct, lan []netip.Prefix, allowLAN bool) RuleSet {
	entries := make(RuleSet, len(direct)+len(lan))
	for _, prefix := range direct {
		entries[prefix] |= FlagDirect
	}
	if allowLAN {
		for _, prefix := range lan {
			entries[prefix] |= FlagDirect | FlagLAN
		}
	}
	return entries
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool {
	return &b
}

var defaultDHCPServerPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// DHCPServerPrefixes is shared by PF generation and connection simulation.
func (cfg MacOSConfig) DHCPServerPrefixes() []netip.Prefix {
	out := slices.Clone(defaultDHCPServerPrefixes)
	if cfg.AllowLANEnabled() {
		for _, p := range cfg.LANPrefixes() {
			if !p.IsValid() || !p.Addr().Is4() {
				continue
			}
			p = p.Masked()
			if !slices.ContainsFunc(out, func(existing netip.Prefix) bool {
				return existing == p || (existing.Bits() <= p.Bits() && existing.Contains(p.Addr()))
			}) {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}
