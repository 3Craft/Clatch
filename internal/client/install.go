package client

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"clatch-gateway/internal/geoip"
	"clatch-gateway/internal/policy"
)

// ProxyIPv4 returns an invalid address for anything the authorized macOS
// command cannot accept, including noncanonical text and synthetic addresses.
func ProxyIPv4(raw string) netip.Addr {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || geoip.FakeIPPool.Contains(ip) || ip.String() != raw {
		return netip.Addr{}
	}
	return ip
}

var ErrFlClashFakeIP = errors.New("FlClash fake address")
var ErrSetupTUN = errors.New("cannot verify the selected TUN")
var ErrSetupDNS = errors.New("no usable IPv4 for proxy server")
var ErrSetupGeoIP = errors.New("could not prepare GeoIP CN")
var ErrSetupChanged = errors.New("setup changed since preview")
var ErrSetupCLI = errors.New("update the CLI for this trial")
var ErrTrialRestore = errors.New("could not restore the previous direct list")
var ErrTrialStatus = errors.New("trial result could not be verified")

// SetupServers accepts only explicit hosts. Bound DNS fan-out even if a
// large subscription is pasted. No resolution occurs while editing.
func SetupServers(raw string) []string {
	var servers []string
	seen := make(map[string]bool)
	domains := 0
	for part := range strings.SplitSeq(raw, ",") {
		host := strings.ToLower(strings.TrimSpace(part))
		if seen[host] {
			continue
		}
		if !ProxyIPv4(host).IsValid() {
			if !policy.ValidNodeDomain(host) {
				return nil
			}
			domains++
		}
		if len(servers) >= 128 || domains > 16 {
			return nil
		}
		seen[host] = true
		servers = append(servers, host)
	}
	return servers
}

func (c *Controller) PreviewSetup(value string, cn, reset bool) {
	s := &c.state
	if c.closed || !s.Can(PlanInstall) {
		return
	}
	s.clearFeedback()
	s.FeedbackAction = PlanInstall
	p := Confirmation{Action: PlanInstall}
	if reset && (!s.Mac || s.Status.State != "inactive" || s.Status.WatchService != "absent" || s.Status.Verify == nil || s.Status.ExternalTrial) {
		s.Problem = ErrSetupChanged
		c.publish()
		return
	}
	if s.Mac && (strings.TrimSpace(value) != "" || cn || reset || s.Status.State == "unconfigured") {
		servers := SetupServers(value)
		if len(servers) == 0 && (reset || s.Status.State != "inactive" || strings.TrimSpace(value) != "") {
			s.Problem = ErrInput
			c.publish()
			return
		}
		p.Install = InstallInput{Servers: strings.Join(servers, ","), GeoIPCN: cn, AddToSaved: !reset && s.Status.State == "inactive", ResetPolicy: reset}
	}
	c.execute(p)
}

// Only the response to a read-only plan can create a StartTrial prompt.
// The original inputs travel with that prompt, not a mutable text field.
func (c *Controller) install(id uint64, p Confirmation) {
	h := c.unix.(Installer)
	if p.Action == KeepTrial || p.Action == RollbackTrial {
		p.Install.Deadline = c.state.Status.ExpiresAt
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		result, err := h.Setup(ctx, p.Action, p.Install)
		c.post(id, func() {
			s := &c.state
			s.Busy = Idle
			defer c.publish()
			if p.Action == PlanInstall {
				if err != nil {
					if result.Status != nil {
						s.setStatus(*result.Status)
						s.setWhitelist(Whitelist{})
					}
					s.Problem = err
					return
				}
				if result.Summary == "" {
					s.Problem = ErrReaderQuery
					return
				}
				p.Action, p.Summary = StartTrial, result.Summary
				s.Prompt = &p
				return
			}
			if errors.Is(err, ErrCancelled) || errors.Is(err, ErrTouchID) {
				s.Problem = err
				return
			}
			s.invalidate()
			s.setWhitelist(Whitelist{})
			if result.Status != nil && result.Status.State != "" {
				s.setStatus(*result.Status)
			}
			if err != nil {
				s.Problem = err
				return
			}
			switch {
			case p.Action == StartTrial && s.Status.State == "pending":
			case p.Action == KeepTrial && s.Status.State == "healthy":
			case p.Action == RollbackTrial && (s.Status.State == "inactive" || s.Status.State == "unconfigured" || s.Status.State == "healthy"):
			default:
				s.Problem = ErrReaderQuery
				return
			}
			s.LastAction = p.Action
		})
	}()
}
