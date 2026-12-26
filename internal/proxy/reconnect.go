package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	defaultReconnectDebounceMS = 50
	deadUplinkDebounce         = 15 * time.Millisecond
)

// ReconnectConfig scopes the optional external-Mihomo helper. It never grants egress
// permissions or alters routing. Endpoints are exact, operator-approved socket peers.
type ReconnectConfig struct {
	Primary    string           `json:"primary"`
	Backup     string           `json:"backup"`
	Executable string           `json:"executable"`
	Endpoints  []netip.AddrPort `json:"endpoints"`
	DebounceMS *int             `json:"debounce_ms,omitempty"`
	FailbackMS int              `json:"failback_ms"`
}

// EffectiveDebounce returns the configured route stabilization window, defaulting to 50ms.
func (c ReconnectConfig) EffectiveDebounce() time.Duration {
	if c.DebounceMS != nil {
		return time.Duration(*c.DebounceMS) * time.Millisecond
	}
	return defaultReconnectDebounceMS * time.Millisecond
}

// ParseReconnectConfig rejects ambiguous devices and all wildcard or private peers.
func ParseReconnectConfig(r io.Reader) (ReconnectConfig, error) {
	var c ReconnectConfig
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return c, errors.New("expected one valid reconnect JSON object")
	}
	for _, name := range []string{c.Primary, c.Backup} {
		if name == "" || len(name) > 15 || name == "lo" || strings.ContainsAny(name, "/ \n\t") || c.Primary == c.Backup {
			return c, errors.New("two distinct WAN device names are required")
		}
	}
	// This is the target OpenWrt path even when validating a config on Windows.
	if !path.IsAbs(c.Executable) || path.Clean(c.Executable) != c.Executable || !slices.Contains([]string{"clash", "clash_meta", "mihomo"}, path.Base(c.Executable)) {
		return c, errors.New("expected the absolute path of a Mihomo executable")
	}
	if c.DebounceMS != nil && (*c.DebounceMS < 0 || *c.DebounceMS > 5000) {
		return c, errors.New("debounce_ms must be in 0..5000")
	}
	if c.FailbackMS < 0 || c.FailbackMS > 60000 {
		return c, errors.New("failback_ms must be in 0..60000")
	}
	if len(c.Endpoints) == 0 || len(c.Endpoints) > 64 {
		return c, errors.New("supply 1..64 IPv4 proxy endpoints")
	}
	for i, p := range c.Endpoints {
		a := p.Addr()
		if p.Port() == 0 || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() ||
			a.As4()[0] == 0 || a.As4()[0] >= 240 ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(a) ||
			netip.MustParsePrefix("198.18.0.0/15").Contains(a) || slices.Contains(c.Endpoints[:i], p) {
			return c, fmt.Errorf("endpoint %d must be a unique public IPv4:port", i)
		}
	}
	return c, nil
}

type uplink struct {
	device string
	index  int
	ip     netip.Addr
}

type transition struct {
	from, to uplink
	seen     time.Time
}
type tracker struct {
	active, pending uplink
	drain           *transition
	since           time.Time
}

func effectiveDebounce(oldGone bool, cfg ReconnectConfig) time.Duration {
	d := cfg.EffectiveDebounce()
	if oldGone && d > deadUplinkDebounce {
		return deadUplinkDebounce
	}
	return d
}

// Require a stable new route. A gap preserves the last known working source but
// cancels pending actions. A same-interface DHCP change only refreshes the baseline.
// When oldGone is true, the previous uplink is already down or stripped of its IP,
// so failover uses a shortened confirmation window and dead-link drains do not stall.
func (s *tracker) update(now time.Time, next uplink, oldGone bool, cfg ReconnectConfig) (transition, bool) {
	if s.drain != nil {
		if next != s.drain.to {
			// A reversal during drain must still retire failed primary sockets.
			s.drain = nil
		} else if oldGone || now.Sub(s.drain.seen) >= time.Duration(cfg.FailbackMS)*time.Millisecond {
			move := *s.drain
			s.drain = nil
			return move, true
		}
	}
	if !next.ip.IsValid() || next == s.active {
		s.pending = uplink{}
		return transition{}, false
	}
	if s.active.device == "" || next.device == s.active.device || next.ip == s.active.ip {
		s.active = next
		s.pending = uplink{}
		return transition{}, false
	}
	if next != s.pending {
		s.pending = next
		s.since = now
	}
	if now.Sub(s.since) < effectiveDebounce(oldGone, cfg) {
		return transition{}, false
	}
	move := transition{s.active, next, s.since}
	s.active = next
	s.pending = uplink{}
	if next.device == cfg.Primary && !oldGone && now.Sub(move.seen) < time.Duration(cfg.FailbackMS)*time.Millisecond {
		s.drain = &move
		return transition{}, false
	}
	return move, true
}

func (s *tracker) nextWait(now time.Time, oldGone bool, cfg ReconnectConfig) (time.Duration, bool) {
	if s.pending.ip.IsValid() {
		rem := effectiveDebounce(oldGone, cfg) - now.Sub(s.since)
		if rem < time.Millisecond {
			rem = time.Millisecond
		}
		return rem, true
	}
	if s.drain != nil {
		rem := time.Duration(cfg.FailbackMS)*time.Millisecond - now.Sub(s.drain.seen)
		if rem < time.Millisecond {
			rem = time.Millisecond
		}
		return rem, true
	}
	return 0, false
}

func (cfg ReconnectConfig) matches(oldIP, src netip.Addr, peer netip.AddrPort) bool {
	return oldIP.Is4() && src == oldIP && slices.Contains(cfg.Endpoints, peer)
}

type ReconnectEvent struct {
	Event     string `json:"event"`
	Apply     bool   `json:"apply"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Matched   int    `json:"matched"`
	Shutdown  int    `json:"shutdown"`
	Skipped   int    `json:"skipped"`
	Remaining *int   `json:"remaining,omitempty"`
	Problem   string `json:"problem,omitempty"`
}
