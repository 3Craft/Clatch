package deploy

import (
	"fmt"
	"net/netip"

	"clatch-gateway/internal/policy"
)

// InstallProfile describes the declarative input to `clatch install plan|apply`.
type InstallProfile struct {
	Schema      int                `json:"schema"`
	Name        string             `json:"name,omitempty"`
	Description string             `json:"description,omitempty"`
	Interface   string             `json:"interface"`
	Address     string             `json:"address"`
	Gateway     string             `json:"gateway"`
	LAN         []string           `json:"lan"`
	PublicIPv6  bool               `json:"public_ipv6"`
	Proxy       *policy.Proxy      `json:"proxy,omitempty"`
	NativeMode  string             `json:"native_mode,omitempty"`
	GeoIP       string             `json:"geoip,omitempty"`
	Diagnostic  *policy.Diagnostic `json:"lan_icmp_diagnostic,omitempty"`
}

// ProfileCheck describes one non-destructive validation result for an install profile.
type ProfileCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"` // pass, warn, fail
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// ReadInstallProfile parses and strictly validates a Clatch install profile JSON.
func ReadInstallProfile(path string) (InstallProfile, error) {
	var profile InstallProfile
	if err := policy.ReadJSONFile(path, &profile, true); err != nil {
		return profile, err
	}
	if profile.Schema != 1 || profile.PublicIPv6 || !policy.ValidInterface(profile.Interface) {
		return profile, fmt.Errorf("expected a schema-1 single-interface IPv4 profile")
	}
	address, err := netip.ParsePrefix(profile.Address)
	upstream, gatewayErr := netip.ParseAddr(profile.Gateway)
	subnet := []netip.Prefix{address.Masked()}
	if err != nil || gatewayErr != nil || !address.Addr().Is4() || !upstream.Is4() ||
		!address.Addr().IsGlobalUnicast() || !upstream.IsGlobalUnicast() ||
		address.Bits() == 0 || address.Addr() == upstream || !address.Contains(upstream) ||
		!policy.UsableSubnetHost(subnet, address.Addr()) || !policy.UsableSubnetHost(subnet, upstream) {
		return profile, fmt.Errorf("static address and upstream must be distinct IPv4 hosts on the connected subnet")
	}
	lanPrefixes, err := policy.Parse(profile.LAN)
	if err != nil {
		return profile, err
	}
	if !policy.HasIPv4(lanPrefixes) {
		return profile, fmt.Errorf("LAN requires at least one canonical IPv4 prefix")
	}
	for _, p := range lanPrefixes {
		if !p.Addr().Is4() {
			return profile, fmt.Errorf("LAN requires explicit canonical IPv4 prefixes")
		}
	}

	cfg := policy.Config{
		Interface:      profile.Interface,
		DiagnosticUID:  999,
		Pins:           "/sys/fs/bpf/clatch",
		ApprovedPolicy: policy.DefaultConfigDir + "/approved-policy.json",
		LAN:            profile.LAN,
		Local:          []string{address.Addr().String() + "/32"},
		Diagnostic:     profile.Diagnostic,
	}
	if profile.Proxy != nil {
		if profile.NativeMode != "" {
			return profile, fmt.Errorf("native_mode is only available for a v2rayA profile")
		}
		if profile.GeoIP != "" {
			return profile, fmt.Errorf("standalone profiles use a CIDR policy file, not geoip")
		}
		cfg.Proxy = profile.Proxy
	} else {
		if profile.NativeMode != "" && profile.NativeMode != "tproxy" && profile.NativeMode != "tun" {
			return profile, fmt.Errorf("native_mode must be tproxy or tun")
		}
		if profile.GeoIP != "" && !policy.CanonicalFilePath(profile.GeoIP) {
			return profile, fmt.Errorf("geoip must be a canonical absolute path")
		}
		cfg.NativeTUN = profile.NativeMode == "tun"
	}
	if err := cfg.Validate(); err != nil {
		return profile, err
	}
	return profile, nil
}

// CheckInstallProfileSchema validates only the declarative schema of an install
// profile file, suitable for offline/non-Linux checks (such as macOS).
func CheckInstallProfileSchema(path string) []ProfileCheck {
	profile, err := ReadInstallProfile(path)
	if err != nil {
		return []ProfileCheck{{
			ID:      "profile.schema",
			Status:  "fail",
			Message: err.Error(),
			Hint:    "Run `clatch schema install-profile` or `clatch init profile` to compare against the schema.",
		}}
	}
	return []ProfileCheck{{
		ID:      "profile.schema",
		Status:  "pass",
		Message: fmt.Sprintf("Valid schema-1 profile for interface %s (%s via %s)", profile.Interface, profile.Address, profile.Gateway),
	}}
}
