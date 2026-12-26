//go:build linux

package handoff

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/gateway"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/proxy"
	"clatch-gateway/internal/system"
)

// LinuxSnapshotter collects live uplink interface, IPv4, default route, proxy-endpoint route,
// and TCX drop counter snapshots on OpenWrt / Linux routed gateways.
type LinuxSnapshotter struct {
	ConfigPath string
	Config     policy.RoutedConfig
}

func (s LinuxSnapshotter) Snapshot(parent context.Context, origin string) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if origin == "" {
		origin = OriginManualCheck
	}
	snap := Snapshot{
		ObservedAt:  time.Now(),
		Origin:      origin,
		Uplinks:     make(map[string]UplinkState, len(s.Config.Uplinks)),
		KernelDrops: make(map[string]uint64, len(s.Config.Uplinks)),
	}

	defRaw, err := system.CommandStdoutContext(ctx, "", "ip", "-4", "-j", "route", "show", "default")
	var defGW netip.Addr
	if err == nil {
		if dev, gw, _, ok := ParseDefaultRouteDevice(defRaw); ok {
			snap.DefaultDevice = dev
			defGW = gw
		}
	}

	for _, u := range s.Config.Uplinks {
		st := UplinkState{
			Network: u.Network,
			Device:  u.Device,
		}
		if iface, iErr := net.InterfaceByName(u.Device); iErr == nil {
			st.Present = true
			st.Ifindex = iface.Index
			st.Up = iface.Flags&net.FlagUp != 0
			st.Carrier = readCarrier(u.Device, iface.Flags)
			if addrs, aErr := iface.Addrs(); aErr == nil {
				for _, a := range addrs {
					if ipnet, ok := a.(*net.IPNet); ok {
						if ip4 := ipnet.IP.To4(); ip4 != nil {
							if addr, ok := netip.AddrFromSlice(ip4); ok && !addr.IsLoopback() {
								st.IPv4 = addr
								break
							}
						}
					}
				}
			}
			if u.Device == snap.DefaultDevice && defGW.IsValid() {
				st.Gateway = defGW
			}
		}
		snap.Uplinks[u.Device] = st
	}

	// Verify actual egress routing for configured proxy endpoints so corporate static routes
	// or policy routes are not misclassified as proxy uplink transitions.
	if h := s.Config.Handoff; h != nil && len(h.ProxyEndpoints) > 0 {
		if hosts, err := endpointHosts(h); err == nil {
			snap.ProxyDevice, snap.ProxyRouteVia = resolveProxyEndpointRoute(ctx, hosts, s.Config)
		}
		snap.ProxyRouteUnknown = snap.ProxyDevice == ""
	}

	// Best-effort read of per-uplink TCX kernel drop counters (never blocks snapshot).
	if stats, sErr := gateway.RoutedUplinkStatsForConfig(s.Config); sErr == nil {
		for key, counters := range stats {
			var denies uint64
			for name, val := range counters {
				if strings.HasPrefix(name, "deny_") {
					denies += val
				}
			}
			snap.KernelDrops[key] = denies
		}
	}

	return snap, nil
}

func readCarrier(dev string, flags net.Flags) bool {
	if raw, err := os.ReadFile(filepath.Join("/sys/class/net", dev, "carrier")); err == nil {
		return strings.TrimSpace(string(raw)) == "1"
	}
	return flags&net.FlagRunning != 0
}

func resolveProxyEndpointRoute(ctx context.Context, endpoints []netip.Prefix, cfg policy.RoutedConfig) (device, matchedEndpoint string) {
	for _, p := range endpoints {
		addr := p.Addr()
		if !addr.Is4() || p.Bits() != 32 {
			return "", ""
		}
		raw, err := system.CommandStdoutContext(ctx, "", "ip", "-4", "-j", "route", "get", addr.String())
		if err != nil {
			return "", ""
		}
		dev, ok := ParseRouteGetDevice(raw)
		if !ok || device != "" && dev != device {
			return "", ""
		}
		if _, ok := cfg.FindUplinkByDevice(dev); !ok {
			return "", ""
		}
		device = dev
		if matchedEndpoint == "" {
			matchedEndpoint = addr.String()
		}
	}
	return device, matchedEndpoint
}

// A preferred source may belong to a different interface. Use it only as
// a wakeup hint, and confirm each endpoint's device with the kernel route.
func routeSourceUDP(dst netip.Addr) (netip.Addr, bool) {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 443)))
	if err != nil {
		return netip.Addr{}, false
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	src := la.AddrPort().Addr().Unmap()
	if !src.Is4() {
		return netip.Addr{}, false
	}
	return src, true
}

// LinuxGuardChecker bridges Coordinator guard checks to gateway.VerifyRoutedTarget.
type LinuxGuardChecker struct {
	ConfigPath string
}

func (g LinuxGuardChecker) VerifyTarget(_ context.Context, network, device string, enforceQuarantine bool) (GuardCheckResult, error) {
	res, err := gateway.VerifyRoutedTarget(g.ConfigPath, network, device, enforceQuarantine)
	if err != nil {
		return GuardCheckResult{}, err
	}
	return GuardCheckResult{
		CommonOK:    res.Common.OK,
		Protected:   res.Protected,
		Quarantined: res.Quarantined,
		Present:     res.Target.Present,
		Ifindex:     res.Target.Ifindex,
		Reason:      res.Reason,
	}, nil
}

// LinuxCleaner implements the legacy inspection contract without a mutation path.
// A process name, an old IP, or an unpinned tuple can go stale between queries.
// The separate reconnect command pins the exact process and socket before acting.
type LinuxCleaner struct{}

func (LinuxCleaner) InspectAndClean(parent context.Context, req CleanupRequest) CleanupResult {
	var out CleanupResult
	switch {
	case !req.DryRun:
		out.SkippedReason = "preview_only"
	case !req.OldSourceIP.Is4():
		out.SkippedReason = "old_source_ip_unknown"
	case len(req.OnlyDestinations) == 0:
		out.SkippedReason = "proxy_endpoints_unconfigured"
	}
	if out.SkippedReason != "" {
		return out
	}
	if _, err := exec.LookPath("ss"); err != nil {
		out.SkippedReason = "ss_unavailable"
		return out
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	var sockets []SocketEntry
	for _, proto := range []string{"tcp", "udp"} {
		flag := "-4Hntp"
		if proto == "udp" {
			flag = "-4Hnup"
		}
		raw, err := system.CommandStdoutContext(ctx, "", "ss", flag)
		if err != nil {
			out.SkippedReason = "socket_query_failed"
			return out
		}
		sockets = append(sockets, FilterSockets(ParseSSSockets(string(raw), proto), req)...)
	}
	out.SocketCandidates = len(sockets)
	out.SocketsRemaining = len(sockets)
	if len(sockets) == 0 {
		return out
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		out.SkippedReason = "conntrack_unavailable"
		return out
	}
	raw, err := system.CommandStdoutContext(ctx, "", "conntrack", "-L", "-f", "ipv4")
	if err != nil {
		out.SkippedReason = "conntrack_query_failed"
		return out
	}
	entries := FilterConntrack(ParseConntrackEntries(string(raw)), req)
	out.ConntrackCandidates = SocketConntrackMatches(entries, sockets)
	out.ConntrackRemaining = out.ConntrackCandidates
	return out
}

// NewLinuxCoordinator wires live Linux snapshotter, guard checker, cleaner, optional external
// Mihomo controller, optional readiness prober, and NDJSON sink.
func NewLinuxCoordinator(cfgPath string, cfg policy.RoutedConfig, stream io.Writer, modeOverride string) (*Coordinator, error) {
	var mihomoCtrl MihomoController
	if cfg.Handoff != nil && cfg.Handoff.Mihomo != nil {
		client, err := proxy.NewMihomoRuntimeClient(*cfg.Handoff.Mihomo)
		if err != nil {
			return nil, fmt.Errorf("init external mihomo controller: %w", err)
		}
		mihomoCtrl = client
	}
	var (
		logPath  string
		maxBytes int64
	)
	if cfg.Handoff != nil {
		logPath = cfg.Handoff.EventLog
		maxBytes = cfg.Handoff.EffectiveEventLogMaxBytes()
	}
	var sink EventSink
	if stream != nil || logPath != "" {
		sink = NewNDJSONSink(stream, logPath, maxBytes)
	}
	return NewCoordinator(cfg, Dependencies{
		Snapshotter:  LinuxSnapshotter{ConfigPath: cfgPath, Config: cfg},
		Guard:        LinuxGuardChecker{ConfigPath: cfgPath},
		Cleaner:      LinuxCleaner{},
		Mihomo:       mihomoCtrl,
		Prober:       DefaultProber{},
		Sink:         sink,
		ModeOverride: modeOverride,
	})
}

// RunLinuxDaemon establishes baseline state and watches NETLINK_ROUTE events plus a low-frequency
// fallback reconcile tick until ctx is cancelled.
func RunLinuxDaemon(ctx context.Context, coord *Coordinator, pollInterval time.Duration) error {
	if coord.EffectiveMode() == policy.HandoffModeDisabled {
		return fmt.Errorf("routed uplink handoff is disabled in config (set handoff.mode to observe or active, or pass --mode observe)")
	}
	if _, err := coord.EstablishBaseline(ctx); err != nil {
		return fmt.Errorf("establish handoff baseline: %w", err)
	}
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}

	triggers := make(chan TransitionTrigger, 32)
	nlErrCh := make(chan error, 1)
	go func() {
		nlErrCh <- WatchNetlink(ctx, triggers)
	}()

	// Lightweight zero-fork UDP route sentinel detects silent kernel route
	// managers (such as GL.iNet kmwan soft failover) without waiting for pollInterval.
	var sentinelAddr netip.Addr
	if hosts, err := endpointHosts(&coord.hcfg); err == nil && len(hosts) > 0 {
		sentinelAddr = hosts[0].Addr()
	} else {
		sentinelAddr = netip.MustParseAddr("1.1.1.1")
	}
	lastSentinelSrc, _ := routeSourceUDP(sentinelAddr)
	sentinelTicker := time.NewTicker(50 * time.Millisecond)
	defer sentinelTicker.Stop()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-nlErrCh:
			if err != nil && ctx.Err() == nil {
				// Degrade gracefully to polling rather than exiting and losing handoff monitoring.
				nlErrCh = nil
			}
		case trig := <-triggers:
			if src, ok := routeSourceUDP(sentinelAddr); ok {
				lastSentinelSrc = src
			}
			coord.Notify(ctx, trig)
		case <-sentinelTicker.C:
			if src, ok := routeSourceUDP(sentinelAddr); ok && src != lastSentinelSrc {
				lastSentinelSrc = src
				coord.Notify(ctx, TransitionTrigger{
					Origin:     OriginPollDetect,
					Reason:     "route_source_changed",
					ObservedAt: time.Now(),
				})
			}
		case <-ticker.C:
			coord.Notify(ctx, TransitionTrigger{
				Origin:     OriginPollDetect,
				Reason:     "periodic_reconcile",
				ObservedAt: time.Now(),
			})
		}
	}
}
