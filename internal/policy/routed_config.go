package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
)

const (
	// LegacyRoutedConfigPath is the legacy path used before /etc/clatch/config.json unification.
	LegacyRoutedConfigPath = DefaultConfigDir + "/openwrt.json"
)

// Uplink maps a logical network name (e.g. "wan") to a physical egress device (e.g. "eth0").
type Uplink struct {
	Network string `json:"network"`
	Device  string `json:"device"`
}

// RoutedConfig describes a multi-interface routed-WAN gateway configuration.
type RoutedConfig struct {
	Schema                 int      `json:"schema"`
	LANDevices             []string `json:"lan_devices"`
	LAN                    []string `json:"lan"`
	Uplinks                []Uplink `json:"uplinks"`
	Policy                 string   `json:"policy"`
	ProxyDevice            string   `json:"proxy_device,omitempty"`
	UnmanagedEgressDevices []string `json:"unmanaged_egress_devices,omitempty"`

	direct []netip.Prefix
	lan    []netip.Prefix
	lan4   string
}

var uplinkNetworkName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// ReadRoutedConfig parses and validates a routed-WAN gateway configuration JSON file.
func ReadRoutedConfig(path string) (RoutedConfig, error) {
	var config RoutedConfig
	if err := readJSON(path, &config, true); err != nil {
		return config, err
	}
	if err := config.Validate(); err != nil {
		return config, err
	}
	return config, nil
}

// Validate validates a RoutedConfig and loads its referenced direct policy prefixes.
func (c *RoutedConfig) Validate() error {
	if c.Schema != 1 || len(c.LANDevices) == 0 || len(c.Uplinks) == 0 || !filePath(c.Policy) {
		return fmt.Errorf("routed gateway config requires schema 1, LAN devices, uplinks and a canonical absolute policy path")
	}
	seen := map[string]bool{}
	for _, lan := range c.LANDevices {
		if !ValidInterface(lan) || seen[lan] {
			return fmt.Errorf("invalid or repeated LAN device %q", lan)
		}
		seen[lan] = true
	}
	if proxy := c.ProxyDevice; proxy != "" {
		if !ValidInterface(proxy) || seen[proxy] {
			return fmt.Errorf("invalid or repeated proxy device %q", proxy)
		}
		seen[proxy] = true
	}
	var networks []string
	for _, uplink := range c.Uplinks {
		if !uplinkNetworkName.MatchString(uplink.Network) || !ValidInterface(uplink.Device) ||
			seen[uplink.Device] || slices.Contains(networks, uplink.Network) {
			return fmt.Errorf("invalid or repeated uplink %s/%s", uplink.Network, uplink.Device)
		}
		seen[uplink.Device] = true
		networks = append(networks, uplink.Network)
	}
	for _, device := range c.UnmanagedEgressDevices {
		if !ValidInterface(device) || seen[device] {
			return fmt.Errorf("invalid or repeated unmanaged egress device %q", device)
		}
		seen[device] = true
	}
	prefixes, err := Parse(c.LAN)
	if err != nil {
		return err
	}
	if !HasIPv4(prefixes) {
		return fmt.Errorf("routed gateway requires protected LAN IPv4 source prefixes")
	}
	c.lan = prefixes
	c.lan4 = Elements(prefixes, 32)

	source, err := ReadSource(c.Policy)
	if err != nil {
		return err
	}
	c.direct, err = Parse(source.Networks)
	if err != nil {
		return err
	}
	if !HasIPv4(c.direct) {
		return fmt.Errorf("routed gateway requires approved IPv4 destinations")
	}
	return nil
}

// DirectPrefixes returns the canonical direct IPv4 prefixes loaded from the policy file.
func (c RoutedConfig) DirectPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(c.direct))
	copy(out, c.direct)
	return out
}

// LANPrefixes returns the canonical protected LAN prefixes.
func (c RoutedConfig) LANPrefixes() ([]netip.Prefix, error) {
	if len(c.lan) > 0 {
		out := make([]netip.Prefix, len(c.lan))
		copy(out, c.lan)
		return out, nil
	}
	return Parse(c.LAN)
}

// LAN4Elements returns the nftables set element list for protected IPv4 LAN prefixes.
func (c RoutedConfig) LAN4Elements() string {
	return c.lan4
}

// Direct4Elements returns the nftables set element list for approved IPv4 direct prefixes.
func (c RoutedConfig) Direct4Elements() string {
	return Elements(c.direct, 32)
}

// PolicyEntries builds the platform-agnostic policy rule set matching WAN enforcement.
func (c RoutedConfig) PolicyEntries() RuleSet {
	return Config{}.Entries(Approved{Prefixes: c.direct})
}

// FindUplink resolves a configured uplink by logical network and physical device.
func (c RoutedConfig) FindUplink(network, device string) (Uplink, error) {
	for _, u := range c.Uplinks {
		if u.Network == network && u.Device == device {
			return u, nil
		}
	}
	return Uplink{}, fmt.Errorf("unconfigured uplink %s/%s", network, device)
}
