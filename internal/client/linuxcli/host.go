// Package linuxcli connects the desktop to the installed single-arm Linux
// gateway. The GUI always runs as the desktop user. A short-lived helper
// performs only the exact action the user requested through polkit.
package linuxcli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/system"
)

var (
	_ client.Linux     = (*Host)(nil)
	_ client.Diagnoser = (*Host)(nil)
	_ client.Installer = (*Host)(nil)
)

type Host struct {
	authorize func(context.Context, ...string) (receipt, error)
	config    string
	prefs     string
	setupMu   sync.Mutex
	preview   string
}

type receipt struct {
	Status        *client.Status        `json:",omitempty"`
	List          *client.Whitelist     `json:",omitempty"`
	GeoIP         *client.GeoIPResult   `json:",omitempty"`
	Health        *client.Health        `json:",omitempty"`
	Explanation   *client.Explanation   `json:",omitempty"`
	Install       *client.InstallResult `json:",omitempty"`
	Preview       string                `json:",omitempty"`
	ProxyInactive bool                  `json:",omitempty"`
	MissingExits  bool                  `json:",omitempty"`
	Retained      bool                  `json:",omitempty"`
}

// Status is also called automatically. The installed gateway configuration
// is root-only and a passive read must not open an authorization dialog.
func (h *Host) Status(ctx context.Context) (client.Status, error) {
	if err := ctx.Err(); err != nil {
		return client.Status{}, err
	}
	if _, err := os.Lstat(h.config); errors.Is(err, os.ErrNotExist) {
		return client.Status{State: "unconfigured"}, nil
	}
	return client.Status{}, client.ErrVerifyPermission
}

func (h *Host) AuthorizedStatus(ctx context.Context) (client.Status, error) {
	return h.status(ctx, "status")
}

func (h *Host) Pause(ctx context.Context, d time.Duration) (client.Status, error) {
	if d <= 0 || d%time.Minute != 0 {
		return client.Status{}, client.ErrMinutes
	}
	return h.status(ctx, "pause", strconv.FormatInt(int64(d/time.Minute), 10))
}

func (h *Host) Resume(ctx context.Context) (client.Status, error) {
	return h.status(ctx, "resume")
}

func (h *Host) status(ctx context.Context, args ...string) (client.Status, error) {
	r, err := h.authorize(ctx, args...)
	if err != nil {
		return client.Status{}, err
	}
	if r.Status == nil || r.Status.State == "" {
		return client.Status{}, client.ErrReaderQuery
	}
	return *r.Status, nil
}

func (h *Host) List(ctx context.Context) (client.Whitelist, error) {
	return h.whitelist(ctx, "show", "")
}

func (h *Host) Add(ctx context.Context, prefix string) (client.Whitelist, error) {
	return h.whitelist(ctx, "add", prefix)
}

func (h *Host) Remove(ctx context.Context, prefix string) (client.Whitelist, error) {
	return h.whitelist(ctx, "remove", prefix)
}

func (h *Host) whitelist(ctx context.Context, action, prefix string) (client.Whitelist, error) {
	args := []string{action}
	if action != "show" {
		cidr, err := client.CanonicalIPv4(prefix)
		if err != nil {
			return client.Whitelist{}, err
		}
		args = append(args, cidr)
	}
	r, err := h.authorize(ctx, args...)
	if err != nil {
		return client.Whitelist{}, err
	}
	if r.List == nil || r.List.Networks == nil {
		return client.Whitelist{}, client.ErrReaderQuery
	}
	return *r.List, nil
}

func validSelection(preset, hash string) bool {
	return (preset == "v2fly" || preset == "loyalsoldier") && geoip.ValidSHA256(hash)
}

func (h *Host) UpdateGeoIP(ctx context.Context, choice client.GeoIPSelection, onApply func()) (client.GeoIPResult, error) {
	if !validSelection(choice.Preset, choice.StateSHA256) {
		return client.GeoIPResult{}, client.ErrGeoIPChanged
	}
	if onApply != nil {
		onApply()
	}
	r, err := h.authorize(ctx, "geoip", choice.Preset, choice.StateSHA256)
	if err != nil {
		return client.GeoIPResult{}, err
	}
	if r.GeoIP == nil {
		return client.GeoIPResult{}, client.ErrReaderQuery
	}
	return *r.GeoIP, nil
}

func (h *Host) Check(ctx context.Context) (client.Health, error) {
	r, err := h.authorize(ctx, "health")
	if err != nil {
		return client.Health{}, err
	}
	if r.Health == nil {
		return client.Health{}, client.ErrReaderQuery
	}
	return *r.Health, nil
}

func (h *Host) Explain(ctx context.Context, addr netip.Addr) (client.Explanation, error) {
	return h.ExplainFlow(ctx, addr, policy.Flow{})
}

func (h *Host) ExplainFlow(ctx context.Context, addr netip.Addr, flow policy.Flow) (client.Explanation, error) {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() || !flow.Valid() {
		return client.Explanation{}, client.ErrInput
	}
	args := []string{"explain", addr.String()}
	if flow != (policy.Flow{}) {
		args = append(args, flow.Protocol, strconv.Itoa(int(flow.Port)), strconv.Itoa(int(flow.SourcePort)), flow.Interface)
	}
	r, err := h.authorize(ctx, args...)
	if err != nil {
		return client.Explanation{}, err
	}
	if r.Explanation == nil || r.Explanation.Address != addr.String() || !r.Explanation.Live || r.Explanation.Flow != flow {
		return client.Explanation{}, client.ErrReaderQuery
	}
	return *r.Explanation, nil
}

type preferences struct {
	Language string `json:"language"`
	Minutes  int    `json:"pause_minutes"`
}

func (h *Host) readPreferences() preferences {
	var p preferences
	if data, err := os.ReadFile(h.prefs); err == nil {
		if json.Unmarshal(data, &p) != nil {
			p = preferences{}
		}
	}
	if !client.ValidLanguage(p.Language) {
		p.Language = "system"
	}
	if !client.ValidMinutes(p.Minutes) {
		p.Minutes = 15
	}
	return p
}

func (h *Host) Preferences() client.Preferences {
	p := h.readPreferences()
	var chinese bool
	for _, variable := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if locale := os.Getenv(variable); locale != "" {
			chinese = strings.HasPrefix(strings.ToLower(locale), "zh")
			break
		}
	}
	return client.Preferences{Language: p.Language, Minutes: p.Minutes, Chinese: chinese}
}

func (h *Host) save(p preferences) error {
	if h.prefs == "" {
		return errors.New("user configuration directory unavailable")
	}
	if err := os.MkdirAll(filepath.Dir(h.prefs), 0700); err != nil {
		return err
	}
	return system.WriteJSONAtomic(h.prefs, p, 0600)
}

func (h *Host) SetLanguage(language string) error {
	if !client.ValidLanguage(language) {
		return errors.New("unsupported desktop language")
	}
	p := h.readPreferences()
	p.Language = language
	return h.save(p)
}

func (h *Host) SetMinutes(minutes int) error {
	if !client.ValidMinutes(minutes) {
		return client.ErrMinutes
	}
	p := h.readPreferences()
	p.Minutes = minutes
	return h.save(p)
}
