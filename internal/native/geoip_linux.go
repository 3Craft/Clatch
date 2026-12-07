//go:build linux

package native

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/policy"
)

// GeoIPSnapshot caches a single read/hash/decode of geoip.dat across multiple approval steps.
type GeoIPSnapshot struct {
	Path   string
	SHA256 string
	Groups map[string][]netip.Prefix
}

// LoadGeoIP reads, hashes, and decodes geoip.dat once.
func LoadGeoIP(config policy.Config, path string) (GeoIPSnapshot, error) {
	var err error
	if path == "" {
		path, err = activeGeoIP(config)
		if err != nil {
			return GeoIPSnapshot{}, err
		}
	}
	if !filepath.IsAbs(path) {
		return GeoIPSnapshot{}, fmt.Errorf("GeoIP path must be absolute")
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return GeoIPSnapshot{}, err
	}
	file, err := os.ReadFile(path)
	if err != nil {
		return GeoIPSnapshot{}, err
	}
	groups, err := decodeGeoIPPrefixes(file)
	if err != nil {
		return GeoIPSnapshot{}, err
	}
	sum := sha256.Sum256(file)
	return GeoIPSnapshot{
		Path:   path,
		SHA256: hex.EncodeToString(sum[:]),
		Groups: groups,
	}, nil
}

// Counts returns per-group IPv4/IPv6 prefix counts directly from the decoded snapshot.
func (s GeoIPSnapshot) Counts() map[string]map[string]int {
	counts := make(map[string]map[string]int, len(s.Groups))
	for code, prefixes := range s.Groups {
		var v4, v6 int
		for _, p := range prefixes {
			if p.Addr().Is4() {
				v4++
			} else {
				v6++
			}
		}
		counts[code] = map[string]int{"ipv4": v4, "ipv6": v6}
	}
	return counts
}

// ReadWhitelist returns the complete SQLite value, including fields owned by v2rayA.
func ReadWhitelist(config policy.Config) (json.RawMessage, error) {
	var current json.RawMessage
	if err := readSetting(config.NativeConfDir, whitelistKey, &current); err != nil {
		return nil, err
	}
	_, err := decodeWhitelist(current)
	return current, err
}

func CheckWhitelist(config policy.Config, approved policy.Approved) error {
	current, err := ReadWhitelist(config)
	if err != nil {
		return err
	}
	if !SameWhitelist(current, approved.Whitelist) {
		return fmt.Errorf("native whitelist differs from the approved snapshot")
	}
	return nil
}

// Approval expands the exact whitelist value using the selected GeoIP data.
func Approval(config policy.Config, raw json.RawMessage, path string) (policy.Approved, error) {
	snap, err := LoadGeoIP(config, path)
	if err != nil {
		return policy.Approved{}, err
	}
	return ApprovalFromSnapshot(config, raw, snap)
}

// ApprovalFromSnapshot expands raw whitelist against an already-decoded GeoIPSnapshot
// without redundant file reads or Prefix<->string conversions.
func ApprovalFromSnapshot(config policy.Config, raw json.RawMessage, snap GeoIPSnapshot) (policy.Approved, error) {
	data, err := decodeWhitelist(raw)
	if err != nil {
		return policy.Approved{}, err
	}
	custom, err := exactNetworks(data.Custom)
	if err != nil {
		return policy.Approved{}, err
	}
	cn, priv := snap.Groups["CN"], snap.Groups["PRIVATE"]
	all := make([]netip.Prefix, 0, len(cn)+len(priv)+len(custom))
	all = append(all, cn...)
	all = append(all, priv...)
	all = append(all, custom...)
	prefixes, err := policy.NormalizePrefixes(all)
	if err != nil {
		return policy.Approved{}, err
	}
	mode := ""
	if config.NativeTUN {
		mode = "tun"
	}
	return config.ValidateApproved(policy.Approved{
		Schema: 1, Created: time.Now().Format(time.RFC3339Nano), NativeMode: mode,
		Networks: policy.Strings(prefixes), NetworkSHA256: policy.Digest(prefixes),
		Whitelist: raw, GeoIP: snap.Path, GeoIPSHA256: snap.SHA256,
	})
}

func CheckApproved(config policy.Config, approved policy.Approved) error {
	if err := CheckMode(config); err != nil {
		return err
	}
	if err := CheckWhitelist(config, approved); err != nil {
		return err
	}
	return checkGeoIPApproval(config, approved, "")
}

func GeoIPCounts(approved policy.Approved) (map[string]map[string]int, error) {
	data, err := os.ReadFile(approved.GeoIP)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != approved.GeoIPSHA256 {
		return nil, fmt.Errorf("native GeoIP changed while reading the whitelist")
	}
	groups, err := decodeGeoIPPrefixes(data)
	if err != nil {
		return nil, err
	}
	return (GeoIPSnapshot{Groups: groups}).Counts(), nil
}

func CheckSavedGeoIP(config policy.Config, approved policy.Approved) error {
	if approved.GeoIP == "" {
		return fmt.Errorf("approved snapshot has no GeoIP path")
	}
	return checkGeoIPApproval(config, approved, approved.GeoIP)
}

func checkGeoIPApproval(config policy.Config, approved policy.Approved, path string) error {
	actual, err := Approval(config, approved.Whitelist, path)
	if err != nil {
		return err
	}
	if actual.GeoIPSHA256 != approved.GeoIPSHA256 {
		return fmt.Errorf("native GeoIP file differs from the approved snapshot")
	}
	if actual.NetworkSHA256 != approved.NetworkSHA256 {
		return fmt.Errorf("expanded native whitelist differs from approved destinations")
	}
	return nil
}

func activeGeoIP(config policy.Config) (string, error) {
	parent, err := manager(config)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(proc(parent.PID), "environ"))
	if err != nil {
		return "", err
	}
	for _, entry := range bytes.Split(data, []byte{0}) {
		directory, present := strings.CutPrefix(string(entry), "XRAY_LOCATION_ASSET=")
		if present && filepath.IsAbs(directory) {
			return filepath.Join(directory, "geoip.dat"), nil
		}
	}
	return "/usr/share/v2raya/geoip.dat", nil
}

func decodeGeoIPPrefixes(data []byte) (map[string][]netip.Prefix, error) {
	decoded, err := policy.DecodeGeoIPGroups(data, []string{"CN", "PRIVATE"}, policy.GeoIPDecodeOptions{
		StrictCanonical: true,
		ExcludeFakeIP:   true,
	})
	if err != nil {
		return nil, err
	}
	if len(decoded["CN"]) < 1000 || len(decoded["PRIVATE"]) == 0 {
		return nil, fmt.Errorf("GeoIP data must contain CN and PRIVATE bypass groups")
	}
	return decoded, nil
}
