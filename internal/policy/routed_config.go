package policy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	// LegacyRoutedConfigPath is the legacy path used before /etc/clatch/config.json unification.
	LegacyRoutedConfigPath = DefaultConfigDir + "/openwrt.json"

	HandoffModeDisabled = "disabled"
	HandoffModeObserve  = "observe"
	HandoffModeActive   = "active"

	DefaultHandoffDebounceMS       = 250
	DefaultHandoffEventLogMaxBytes = 128 * 1024
	DefaultMihomoTimeoutMS         = 1500
	DefaultMihomoMaxRetries        = 1
	DefaultProbeTimeoutMS          = 2000
	DefaultProbeMaxWindowMS        = 10000
	DefaultProbeRetryIntervalMS    = 250
)

// Uplink maps a logical network name (e.g. "wan") to a physical egress device (e.g. "eth0").
type Uplink struct {
	Network string `json:"network"`
	Device  string `json:"device"`
}

// ExternalMihomoConfig configures runtime coordination with an externally managed Mihomo
// controller (such as OpenClash) without treating it as a Clatch-managed proxy service.
type ExternalMihomoConfig struct {
	Controller      string `json:"controller"`
	SecretFile      string `json:"secret_file,omitempty"`
	SecretUCIOption string `json:"secret_uci_option,omitempty"`
	TimeoutMS       int    `json:"timeout_ms,omitempty"`
	MaxRetries      int    `json:"max_retries,omitempty"`
}

// HandoffProbeConfig configures an optional controlled client probe through the proxy
// to verify business recovery after an uplink transition. The target must be outside
// the direct whitelist.
type HandoffProbeConfig struct {
	ProxyURL               string `json:"proxy_url"`
	ProxyAuthFile          string `json:"proxy_auth_file,omitempty"`
	ProxyUsernameUCIOption string `json:"proxy_username_uci_option,omitempty"`
	ProxyPasswordUCIOption string `json:"proxy_password_uci_option,omitempty"`
	TargetURL              string `json:"target_url"`
	TargetIP               string `json:"target_ip,omitempty"`
	TimeoutMS              int    `json:"timeout_ms,omitempty"`
	MaxWindowMS            int    `json:"max_window_ms,omitempty"`
	RetryIntervalMS        int    `json:"retry_interval_ms,omitempty"`
}

// UplinkHandoffConfig configures routed-WAN uplink switch observation and optional active
// connection handoff. Feature is disabled by default unless Mode is "observe" or "active".
type UplinkHandoffConfig struct {
	Mode              string                `json:"mode,omitempty"`
	PrimaryNetwork    string                `json:"primary_network,omitempty"`
	BackupNetwork     string                `json:"backup_network,omitempty"`
	HandoverConfirmed bool                  `json:"handover_confirmed,omitempty"`
	ProtectedPrefixes []string              `json:"protected_prefixes,omitempty"`
	ProxyEndpoints    []string              `json:"proxy_endpoints,omitempty"`
	ProxyProcesses    []string              `json:"proxy_processes,omitempty"`
	DebounceMS        int                   `json:"debounce_ms,omitempty"`
	FailbackDrainSec  int                   `json:"failback_drain_sec,omitempty"`
	EventLog          string                `json:"event_log,omitempty"`
	EventLogMaxBytes  int64                 `json:"event_log_max_bytes,omitempty"`
	Mihomo            *ExternalMihomoConfig `json:"mihomo,omitempty"`
	ReadinessProbe    *HandoffProbeConfig   `json:"readiness_probe,omitempty"`

	protectedPrefixes []netip.Prefix
	proxyEndpoints    []netip.Prefix
}

// RoutedConfig describes a multi-interface routed-WAN gateway configuration.
type RoutedConfig struct {
	Schema                 int                  `json:"schema"`
	LANDevices             []string             `json:"lan_devices"`
	LAN                    []string             `json:"lan"`
	Uplinks                []Uplink             `json:"uplinks"`
	Policy                 string               `json:"policy"`
	ProxyDevice            string               `json:"proxy_device,omitempty"`
	UnmanagedEgressDevices []string             `json:"unmanaged_egress_devices,omitempty"`
	Handoff                *UplinkHandoffConfig `json:"handoff,omitempty"`

	direct []netip.Prefix
	lan    []netip.Prefix
	lan4   string
}

var (
	uplinkNetworkName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	uciOptionPath     = regexp.MustCompile(`^[A-Za-z0-9_]+\.([A-Za-z0-9_]+|@[A-Za-z0-9_]+\[[0-9]+\])\.[A-Za-z0-9_]+$`)
	processNameExpr   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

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
	c.direct = source.Prefixes
	if !HasIPv4(c.direct) {
		return fmt.Errorf("routed gateway requires approved IPv4 destinations")
	}
	if c.Handoff != nil {
		if err := c.validateHandoff(networks); err != nil {
			return err
		}
	}
	return nil
}

func (c *RoutedConfig) validateHandoff(networks []string) error {
	h := c.Handoff
	switch h.Mode {
	case "", HandoffModeDisabled, HandoffModeObserve, HandoffModeActive:
	default:
		return fmt.Errorf("handoff mode must be disabled, observe, or active (got %q)", h.Mode)
	}
	if h.PrimaryNetwork != "" && !slices.Contains(networks, h.PrimaryNetwork) {
		return fmt.Errorf("handoff primary_network %q is not a configured uplink", h.PrimaryNetwork)
	}
	if h.BackupNetwork != "" && !slices.Contains(networks, h.BackupNetwork) {
		return fmt.Errorf("handoff backup_network %q is not a configured uplink", h.BackupNetwork)
	}
	if h.PrimaryNetwork != "" && h.PrimaryNetwork == h.BackupNetwork {
		return fmt.Errorf("handoff primary_network and backup_network must differ")
	}
	if len(h.ProtectedPrefixes) > 0 {
		parsed, err := Parse(h.ProtectedPrefixes)
		if err != nil {
			return fmt.Errorf("handoff protected_prefixes: %w", err)
		}
		h.protectedPrefixes = parsed
	}
	if len(h.ProxyEndpoints) > 0 {
		parsed, err := Parse(h.ProxyEndpoints)
		if err != nil {
			return fmt.Errorf("handoff proxy_endpoints: %w", err)
		}
		for _, p := range parsed {
			if !p.Addr().Is4() {
				return fmt.Errorf("handoff proxy_endpoints must contain IPv4 prefixes (got %s)", p)
			}
		}
		h.proxyEndpoints = parsed
	}
	for _, proc := range h.ProxyProcesses {
		if !processNameExpr.MatchString(proc) {
			return fmt.Errorf("invalid handoff proxy process name %q", proc)
		}
	}
	if h.DebounceMS != 0 && (h.DebounceMS < 20 || h.DebounceMS > 10000) {
		return fmt.Errorf("handoff debounce_ms must be between 20 and 10000")
	}
	if h.FailbackDrainSec < 0 || h.FailbackDrainSec > 600 {
		return fmt.Errorf("handoff failback_drain_sec must be between 0 and 600")
	}
	if h.EventLog != "" && !filePath(h.EventLog) {
		return fmt.Errorf("handoff event_log must be a canonical absolute path")
	}
	if h.EventLogMaxBytes != 0 && (h.EventLogMaxBytes < 4096 || h.EventLogMaxBytes > 16*1024*1024) {
		return fmt.Errorf("handoff event_log_max_bytes must be between 4096 and 16777216")
	}
	if h.Mihomo != nil {
		if err := validateExternalMihomo(h.Mihomo); err != nil {
			return err
		}
	}
	if h.ReadinessProbe != nil {
		if err := validateHandoffProbe(h.ReadinessProbe); err != nil {
			return err
		}
	}
	return nil
}

func validateExternalMihomo(m *ExternalMihomoConfig) error {
	ctrl := strings.TrimSpace(m.Controller)
	if ctrl == "" {
		return fmt.Errorf("handoff mihomo controller address is required")
	}
	raw := ctrl
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" && u.Path != "/" {
		return fmt.Errorf("invalid handoff mihomo controller %q", m.Controller)
	}
	host := u.Hostname()
	if !isLoopbackHost(host) {
		return fmt.Errorf("handoff mihomo controller host %q must be loopback", host)
	}
	if u.Port() == "" {
		return fmt.Errorf("handoff mihomo controller %q must include a port", m.Controller)
	}
	if m.SecretFile != "" && m.SecretUCIOption != "" {
		return fmt.Errorf("handoff mihomo secret_file and secret_uci_option are mutually exclusive")
	}
	if m.SecretFile != "" && !filePath(m.SecretFile) {
		return fmt.Errorf("handoff mihomo secret_file must be a canonical absolute path")
	}
	if m.SecretUCIOption != "" && !uciOptionPath.MatchString(m.SecretUCIOption) {
		return fmt.Errorf("handoff mihomo secret_uci_option must match section.name.option")
	}
	if m.TimeoutMS != 0 && (m.TimeoutMS < 200 || m.TimeoutMS > 10000) {
		return fmt.Errorf("handoff mihomo timeout_ms must be between 200 and 10000")
	}
	if m.MaxRetries < 0 || m.MaxRetries > 3 {
		return fmt.Errorf("handoff mihomo max_retries must be between 0 and 3")
	}
	return nil
}

func validateHandoffProbe(p *HandoffProbeConfig) error {
	rawProxy := strings.TrimSpace(p.ProxyURL)
	if !strings.EqualFold(rawProxy, "transparent") {
		pu, err := url.Parse(rawProxy)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "socks5" && pu.Scheme != "socks5h") || pu.Host == "" {
			return fmt.Errorf("handoff readiness_probe proxy_url must be \"transparent\" or a valid http/socks5 URL")
		}
		if pu.User != nil {
			return fmt.Errorf("handoff readiness_probe proxy_url must not embed credentials; use proxy_auth_file or UCI options")
		}
		if !isLoopbackHost(pu.Hostname()) {
			return fmt.Errorf("handoff readiness_probe proxy_url host %q must be loopback", pu.Hostname())
		}
	}
	hasAuthFile := p.ProxyAuthFile != ""
	hasUCIUser := p.ProxyUsernameUCIOption != ""
	hasUCIPass := p.ProxyPasswordUCIOption != ""
	if hasAuthFile && (hasUCIUser || hasUCIPass) {
		return fmt.Errorf("handoff readiness_probe proxy_auth_file and UCI credential options are mutually exclusive")
	}
	if hasAuthFile && !filePath(p.ProxyAuthFile) {
		return fmt.Errorf("handoff readiness_probe proxy_auth_file must be a canonical absolute path")
	}
	if hasUCIUser != hasUCIPass {
		return fmt.Errorf("handoff readiness_probe proxy_username_uci_option and proxy_password_uci_option must be set together")
	}
	if hasUCIUser && !uciOptionPath.MatchString(p.ProxyUsernameUCIOption) {
		return fmt.Errorf("handoff readiness_probe proxy_username_uci_option must match package.section.option")
	}
	if hasUCIPass && !uciOptionPath.MatchString(p.ProxyPasswordUCIOption) {
		return fmt.Errorf("handoff readiness_probe proxy_password_uci_option must match package.section.option")
	}
	tu, err := url.Parse(strings.TrimSpace(p.TargetURL))
	if err != nil || (tu.Scheme != "http" && tu.Scheme != "https") || tu.Hostname() == "" {
		return fmt.Errorf("handoff readiness_probe target_url must be a valid http or https URL")
	}
	if p.TargetIP != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(p.TargetIP))
		if err != nil || !addr.Is4() {
			return fmt.Errorf("handoff readiness_probe target_ip must be a valid IPv4 address")
		}
	}
	if p.TimeoutMS != 0 && (p.TimeoutMS < 200 || p.TimeoutMS > 15000) {
		return fmt.Errorf("handoff readiness_probe timeout_ms must be between 200 and 15000")
	}
	if p.MaxWindowMS != 0 && (p.MaxWindowMS < 500 || p.MaxWindowMS > 60000) {
		return fmt.Errorf("handoff readiness_probe max_window_ms must be between 500 and 60000")
	}
	if p.RetryIntervalMS != 0 && (p.RetryIntervalMS < 25 || p.RetryIntervalMS > 5000) {
		return fmt.Errorf("handoff readiness_probe retry_interval_ms must be between 25 and 5000")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// EffectiveMode returns the configured handoff mode, defaulting to "disabled".
func (h *UplinkHandoffConfig) EffectiveMode() string {
	if h == nil || h.Mode == "" {
		return HandoffModeDisabled
	}
	return h.Mode
}

// ProtectedPrefixList returns parsed prefixes whose connections must never be interrupted.
func (h *UplinkHandoffConfig) ProtectedPrefixList() []netip.Prefix {
	if h == nil {
		return nil
	}
	if len(h.protectedPrefixes) > 0 {
		return slices.Clone(h.protectedPrefixes)
	}
	if len(h.ProtectedPrefixes) == 0 {
		return nil
	}
	parsed, err := Parse(h.ProtectedPrefixes)
	if err != nil {
		return nil
	}
	return parsed
}

// ProxyEndpointPrefixes returns parsed IPv4 prefixes for approved proxy upstream endpoints.
func (h *UplinkHandoffConfig) ProxyEndpointPrefixes() []netip.Prefix {
	if h == nil {
		return nil
	}
	if len(h.proxyEndpoints) > 0 {
		return slices.Clone(h.proxyEndpoints)
	}
	if len(h.ProxyEndpoints) == 0 {
		return nil
	}
	parsed, err := Parse(h.ProxyEndpoints)
	if err != nil {
		return nil
	}
	return parsed
}

// EffectiveProxyProcesses returns the configured proxy process names or safe defaults.
func (h *UplinkHandoffConfig) EffectiveProxyProcesses() []string {
	if h != nil && len(h.ProxyProcesses) > 0 {
		return slices.Clone(h.ProxyProcesses)
	}
	return []string{"mihomo", "clash"}
}

// EffectiveDebounceMS returns the debounce window in milliseconds.
func (h *UplinkHandoffConfig) EffectiveDebounceMS() int {
	if h != nil && h.DebounceMS > 0 {
		return h.DebounceMS
	}
	return DefaultHandoffDebounceMS
}

// EffectiveEventLogMaxBytes returns the local NDJSON rotation threshold.
func (h *UplinkHandoffConfig) EffectiveEventLogMaxBytes() int64 {
	if h != nil && h.EventLogMaxBytes > 0 {
		return h.EventLogMaxBytes
	}
	return DefaultHandoffEventLogMaxBytes
}

// EffectiveTimeoutMS returns the Mihomo controller HTTP timeout in milliseconds.
func (m *ExternalMihomoConfig) EffectiveTimeoutMS() int {
	if m != nil && m.TimeoutMS > 0 {
		return m.TimeoutMS
	}
	return DefaultMihomoTimeoutMS
}

// EffectiveMaxRetries returns bounded retries for transient controller errors.
func (m *ExternalMihomoConfig) EffectiveMaxRetries() int {
	if m == nil {
		return 0
	}
	if m.MaxRetries > 0 {
		return m.MaxRetries
	}
	return DefaultMihomoMaxRetries
}

// DirectPrefixes returns the canonical direct IPv4 prefixes loaded from the policy file.
func (c RoutedConfig) DirectPrefixes() []netip.Prefix {
	return slices.Clone(c.direct)
}

// LANPrefixes returns the canonical protected LAN prefixes.
func (c RoutedConfig) LANPrefixes() ([]netip.Prefix, error) {
	if len(c.lan) > 0 {
		return slices.Clone(c.lan), nil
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
	entries := make(RuleSet, len(c.direct))
	for _, prefix := range c.direct {
		entries[prefix] = FlagDirect
	}
	return entries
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

// FindUplinkByDevice resolves a configured uplink by physical interface name.
func (c RoutedConfig) FindUplinkByDevice(device string) (Uplink, bool) {
	for _, u := range c.Uplinks {
		if u.Device == device {
			return u, true
		}
	}
	return Uplink{}, false
}

// FindUplinkByNetwork resolves a configured uplink by logical network name.
func (c RoutedConfig) FindUplinkByNetwork(network string) (Uplink, bool) {
	for _, u := range c.Uplinks {
		if u.Network == network {
			return u, true
		}
	}
	return Uplink{}, false
}
