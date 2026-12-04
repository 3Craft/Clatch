package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"clatch-gateway/internal/guard"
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
	lan4   string
}

var uplinkNetworkName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// ReadRoutedConfig parses and validates a routed-WAN gateway configuration JSON file.
func ReadRoutedConfig(path string) (RoutedConfig, error) {
	var config RoutedConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return config, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return config, fmt.Errorf("unexpected data after routed gateway config")
	}
	if config.Schema != 1 || len(config.LANDevices) == 0 || len(config.Uplinks) == 0 ||
		!filepath.IsAbs(config.Policy) || filepath.Clean(config.Policy) != config.Policy {
		return config, fmt.Errorf("routed gateway config requires schema 1, LAN devices, uplinks and an absolute policy path")
	}
	seen := map[string]bool{"lo": true}
	for _, lan := range config.LANDevices {
		if !ValidInterface(lan) || seen[lan] {
			return config, fmt.Errorf("invalid or repeated LAN device %q", lan)
		}
		seen[lan] = true
	}
	if proxy := config.ProxyDevice; proxy != "" {
		if !ValidInterface(proxy) || seen[proxy] {
			return config, fmt.Errorf("invalid or repeated proxy device %q", proxy)
		}
		seen[proxy] = true
	}
	var networks []string
	for _, uplink := range config.Uplinks {
		if !uplinkNetworkName.MatchString(uplink.Network) || !ValidInterface(uplink.Device) ||
			seen[uplink.Device] || slices.Contains(networks, uplink.Network) {
			return config, fmt.Errorf("invalid or repeated uplink %s/%s", uplink.Network, uplink.Device)
		}
		seen[uplink.Device] = true
		networks = append(networks, uplink.Network)
	}
	for _, device := range config.UnmanagedEgressDevices {
		if !ValidInterface(device) || seen[device] {
			return config, fmt.Errorf("invalid or repeated unmanaged egress device %q", device)
		}
		seen[device] = true
	}
	prefixes, err := Parse(config.LAN)
	if err != nil {
		return config, err
	}
	config.lan4 = Elements(prefixes, 32)
	if config.lan4 == "" {
		return config, fmt.Errorf("routed gateway requires protected LAN IPv4 source prefixes")
	}
	source, err := ReadSource(config.Policy)
	if err != nil {
		return config, err
	}
	config.direct, err = Parse(source.Networks)
	if err != nil {
		return config, err
	}
	if Elements(config.direct, 32) == "" {
		return config, fmt.Errorf("routed gateway requires approved IPv4 destinations")
	}
	return config, nil
}

// DirectPrefixes returns the canonical direct IPv4 prefixes loaded from the policy file.
func (c RoutedConfig) DirectPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(c.direct))
	copy(out, c.direct)
	return out
}

// LANPrefixes parses and returns the canonical protected LAN prefixes.
func (c RoutedConfig) LANPrefixes() ([]netip.Prefix, error) {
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

// PolicyEntries builds the guard policy trie map matching WAN enforcement.
func (c RoutedConfig) PolicyEntries() guard.Policy {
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
