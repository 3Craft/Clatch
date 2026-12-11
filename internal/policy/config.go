package policy

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	DefaultConfigDir  = "/etc/clatch"
	DefaultConfigPath = DefaultConfigDir + "/config.json"
)

var (
	interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	serviceName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]*$`)
)

type Diagnostic struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type Proxy struct {
	Kind         string `json:"kind"`
	Mode         string `json:"mode"`
	Service      string `json:"service"`
	Binary       string `json:"binary,omitempty"`
	Config       string `json:"config,omitempty"`
	TPROXYPort   uint16 `json:"tproxy_port,omitempty"`
	PolicySource string `json:"policy_source"`
	DNSAddress   string `json:"dns_address"`
	DNSPort      uint16 `json:"dns_port"`
}

type ProbeRoute struct {
	Destination string `json:"destination"`
	Via         string `json:"via"`
}

type Config struct {
	Interface      string       `json:"interface"`
	DiagnosticUID  uint32       `json:"diagnostic_uid"`
	PublicIPv6     bool         `json:"public_ipv6"`
	Pins           string       `json:"pins"`
	ApprovedPolicy string       `json:"policy"`
	RulesFile      string       `json:"rules_file,omitempty"`
	LAN            []string     `json:"lan"`
	Local          []string     `json:"local"`
	Diagnostic     *Diagnostic  `json:"lan_icmp_diagnostic,omitempty"`
	Proxy          *Proxy       `json:"proxy"`
	ProbeRoutes    []ProbeRoute `json:"probe_routes,omitempty"`

	LANPrefixes   []netip.Prefix `json:"-"`
	LocalPrefixes []netip.Prefix `json:"-"`
}

func ReadConfig(path string) (Config, error) {
	var config Config
	err := readJSON(path, &config, true)
	if err == nil {
		err = config.Validate()
	}
	return config, err
}

func ValidInterface(name string) bool {
	return interfaceName.MatchString(name) && name != "." && name != ".." && name != "lo"
}

// CanonicalFilePath accepts native absolute file paths and, for offline
// verification on Windows, the POSIX paths used on Linux and macOS targets.
func CanonicalFilePath(name string) bool {
	if filepath.IsAbs(name) {
		return filepath.Clean(name) == name && filepath.Dir(name) != name
	}
	return path.IsAbs(name) && path.Clean(name) == name && name != "/" && !strings.Contains(name, `\`)
}

func filePath(path string) bool {
	return CanonicalFilePath(path)
}

func (c *Config) Validate() error {
	if !ValidInterface(c.Interface) || c.DiagnosticUID == 0 ||
		c.DiagnosticUID == 65534 || c.DiagnosticUID == ^uint32(0) ||
		c.PublicIPv6 {
		return fmt.Errorf("invalid egress interface, diagnostic identity, or IPv6 mode")
	}
	if !filePath(c.Pins) || !filePath(c.ApprovedPolicy) ||
		(c.RulesFile != "" && !filePath(c.RulesFile)) {
		return fmt.Errorf("guard paths must be canonical absolute paths")
	}
	if c.Proxy == nil {
		return fmt.Errorf("proxy backend configuration is required")
	}
	var err error
	if c.LANPrefixes, err = Parse(c.LAN); err != nil {
		return err
	}
	if c.LocalPrefixes, err = ParseHosts(c.Local); err != nil {
		return err
	}
	if !HasIPv4(c.LANPrefixes) || !HasIPv4(c.LocalPrefixes) {
		return fmt.Errorf("IPv4 LAN and local addresses are required")
	}
	for _, prefix := range c.LocalPrefixes {
		if prefix.Bits() != prefix.Addr().BitLen() || !Match(c.LANPrefixes, prefix) {
			return fmt.Errorf("local address %s must be a host in the LAN", prefix)
		}
	}
	if err := c.Proxy.validate(); err != nil {
		return err
	}
	if c.IsTUN() {
		network := netip.MustParsePrefix("172.31.255.0/30")
		for _, prefix := range c.LANPrefixes {
			if prefix.Overlaps(network) {
				return fmt.Errorf("TUN address overlaps LAN %s", prefix)
			}
		}
	}
	if c.Diagnostic != nil {
		if !c.IsTUN() {
			return fmt.Errorf("LAN diagnostics require TUN mode")
		}
		source, sourceErr := ipv4Host(c.Diagnostic.Source)
		destination, destErr := ipv4Host(c.Diagnostic.Destination)
		if sourceErr != nil || destErr != nil || !Match(c.LANPrefixes, source) ||
			Match(c.LANPrefixes, destination) || Match(c.LocalPrefixes, source) ||
			!UsableSubnetHost(c.LANPrefixes, source.Addr()) {
			return fmt.Errorf("diagnostic pair must use a LAN client and a distinct off-LAN destination")
		}
	}
	for _, route := range c.ProbeRoutes {
		dest, err := netip.ParsePrefix(route.Destination)
		via, viaErr := netip.ParseAddr(route.Via)
		if err != nil || viaErr != nil || !dest.Addr().Is4() || dest.Bits() == 0 || dest.Masked() != dest ||
			!via.Is4() || !via.IsGlobalUnicast() {
			return fmt.Errorf("invalid probe route %q via %q", route.Destination, route.Via)
		}
	}
	return nil
}

func ipv4Host(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	addr := prefix.Addr()
	if err != nil || !addr.Is4() || prefix.Bits() != 32 || !addr.IsGlobalUnicast() {
		return netip.Prefix{}, fmt.Errorf("expected unicast IPv4 address %q", value)
	}
	return prefix, nil
}

// UsableSubnetHost reports whether addr is a usable host address inside at least one
// prefix (excluding network and broadcast addresses for IPv4 prefixes shorter than /31).
func UsableSubnetHost(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			if prefix.Bits() >= 31 {
				return true
			}
			network := prefix.Addr().As4()
			host := addr.As4()
			first := binary.BigEndian.Uint32(network[:])
			last := first | (uint32(1)<<(32-prefix.Bits()) - 1)
			value := binary.BigEndian.Uint32(host[:])
			if value > first && value < last {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) validate() error {
	if p.Mode == "" {
		p.Mode = "tproxy"
	}
	switch p.Kind {
	case "mihomo", "sing-box", "generic":
		if p.Mode != "tproxy" && p.Mode != "tun" {
			return fmt.Errorf("invalid %s interception mode %q", p.Kind, p.Mode)
		}
	case "v2ray-core", "xray-core":
		if p.Mode != "tproxy" {
			return fmt.Errorf("invalid standalone interception mode %q", p.Mode)
		}
	default:
		return fmt.Errorf("unknown standalone backend %q", p.Kind)
	}
	if p.Mode == "tun" && p.TPROXYPort != 0 {
		return fmt.Errorf("TUN interception mode cannot set tproxy_port")
	}
	if p.TPROXYPort != 0 && p.TPROXYPort < 1024 {
		return fmt.Errorf("tproxy_port must be between 1024 and 65535")
	}
	if p.Kind == "generic" && p.Mode == "tproxy" && p.TPROXYPort < 1024 {
		return fmt.Errorf("generic TPROXY backend requires tproxy_port >= 1024")
	}
	dns, err := netip.ParseAddr(p.DNSAddress)
	if err != nil || !dns.Is4() || !dns.IsLoopback() || p.DNSPort == 0 {
		return fmt.Errorf("standalone backend needs an IPv4 loopback DNS endpoint")
	}
	if !serviceName.MatchString(p.Service) || !filePath(p.PolicySource) {
		return fmt.Errorf("standalone backend service or policy_source is invalid")
	}
	if p.Kind == "generic" {
		if (p.Binary != "" && !filePath(p.Binary)) || (p.Config != "" && !filePath(p.Config)) {
			return fmt.Errorf("generic backend optional binary or config path is invalid")
		}
	} else if !filePath(p.Binary) || !filePath(p.Config) {
		return fmt.Errorf("standalone backend binary or config path is invalid")
	}
	return nil
}

func (c Config) IsTUN() bool {
	return c.Proxy != nil && c.Proxy.Mode == "tun"
}

func (c Config) TUNDevice() string {
	if c.IsTUN() {
		return "clatch-tun"
	}
	return ""
}

type Approved struct {
	Schema        int             `json:"schema"`
	Created       string          `json:"created,omitempty"`
	Networks      []string        `json:"networks"`
	NetworkSHA256 string          `json:"network_sha256"`
	ProxyKind     string          `json:"proxy_kind,omitempty"`
	ProxyMode     string          `json:"proxy_mode,omitempty"`
	Transition    json.RawMessage `json:"transition,omitempty"`
	SourcePolicy  json.RawMessage `json:"source_policy,omitempty"`
	SourceSHA256  string          `json:"source_sha256,omitempty"`

	Prefixes []netip.Prefix `json:"-"`
}

func (c Config) ReadApproved() (Approved, error) {
	var approved Approved
	if err := readJSON(c.ApprovedPolicy, &approved, false); err != nil {
		return Approved{}, err
	}
	return c.ValidateApproved(approved)
}

func (c Config) ValidateApproved(approved Approved) (Approved, error) {
	prefixes, err := Parse(approved.Networks)
	if err != nil {
		return Approved{}, err
	}
	if !HasIPv4(prefixes) || Digest(prefixes) != approved.NetworkSHA256 {
		return Approved{}, fmt.Errorf("approved policy is empty or its digest differs")
	}
	if c.Proxy == nil {
		return Approved{}, fmt.Errorf("proxy backend configuration is required")
	}
	mode := approved.ProxyMode
	if mode == "" {
		mode = "tproxy"
	}
	if approved.Schema != 2 || c.Proxy.Kind != approved.ProxyKind || c.Proxy.Mode != mode {
		return Approved{}, fmt.Errorf("approved policy belongs to a different standalone backend")
	}
	for _, lan := range c.LANPrefixes {
		if !Match(prefixes, lan) {
			return Approved{}, fmt.Errorf("LAN %s is missing from the approved policy", lan)
		}
	}
	approved.Prefixes = prefixes
	return approved, nil
}

func (c Config) Entries(approved Approved) RuleSet {
	entries := make(RuleSet, len(approved.Prefixes)+len(c.LANPrefixes)+len(c.LocalPrefixes)+2)
	for _, prefix := range approved.Prefixes {
		entries[prefix] = FlagDirect
	}
	for _, prefix := range c.LANPrefixes {
		entries[prefix] = FlagDirect | FlagLAN
	}
	for _, prefix := range c.LocalPrefixes {
		entries[prefix] = FlagDirect | FlagLAN | FlagLocal
	}
	if c.Diagnostic != nil {
		source, _ := ipv4Host(c.Diagnostic.Source)
		destination, _ := ipv4Host(c.Diagnostic.Destination)
		entries[source] = FlagDirect | FlagLAN | FlagDiagnosticClient
		flags := FlagDiagnosticDestination
		if Match(approved.Prefixes, destination) {
			flags |= FlagDirect
		}
		entries[destination] = flags
	}
	return entries
}

// DecodeStrictJSON decodes a single JSON document using UseNumber, optional
// DisallowUnknownFields, and rejects trailing non-whitespace data.
func DecodeStrictJSON(data []byte, dest any, strict bool) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

// ReadJSONFile reads and decodes a single JSON document from path.
func ReadJSONFile(path string, dest any, strict bool) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := DecodeStrictJSON(data, dest, strict); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func readJSON(path string, dest any, strict bool) error {
	return ReadJSONFile(path, dest, strict)
}
