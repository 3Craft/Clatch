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

// ReconnectConfig scopes the optional external-Mihomo helper. It never grants egress
// permissions or alters routing. Endpoints are exact, operator-approved socket peers.
type ReconnectConfig struct {
	Primary    string           `json:"primary"`
	Backup     string           `json:"backup"`
	Executable string           `json:"executable"`
	Endpoints  []netip.AddrPort `json:"endpoints"`
	FailbackMS int              `json:"failback_ms"`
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

// Require a stable new route. A gap preserves the last known working source but
// cancels pending actions. A same-interface DHCP change only refreshes the baseline.
func (s *tracker) update(now time.Time, next uplink, cfg ReconnectConfig) (transition, bool) {
	if s.drain != nil {
		if next != s.drain.to {
			// A reversal during drain must still retire failed primary sockets.
			s.drain = nil
		} else if now.Sub(s.drain.seen) >= time.Duration(cfg.FailbackMS)*time.Millisecond {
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
		return transition{}, false
	}
	if now.Sub(s.since) < 100*time.Millisecond {
		return transition{}, false
	}
	move := transition{s.active, next, s.since}
	s.active = next
	s.pending = uplink{}
	if next.device == cfg.Primary && now.Sub(move.seen) < time.Duration(cfg.FailbackMS)*time.Millisecond {
		s.drain = &move
		return transition{}, false
	}
	return move, true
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
