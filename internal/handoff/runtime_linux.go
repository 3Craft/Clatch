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

func (s LinuxSnapshotter) Snapshot(_ context.Context, origin string) (Snapshot, error) {
	if origin == "" {
		origin = OriginManualCheck
	}
	snap := Snapshot{
		ObservedAt:  time.Now(),
		Origin:      origin,
		Uplinks:     make(map[string]UplinkState, len(s.Config.Uplinks)),
		KernelDrops: make(map[string]uint64, len(s.Config.Uplinks)),
	}

	defRaw, err := system.Command("", "ip", "-4", "-j", "route", "show", "default")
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
	if s.Config.Handoff != nil {
		if dev, via := resolveProxyEndpointRoute(s.Config.Handoff.ProxyEndpointPrefixes(), s.Config); dev != "" {
			snap.ProxyDevice = dev
			snap.ProxyRouteVia = via
		}
	}

	// Best-effort read of per-uplink TCX kernel drop counters (never blocks snapshot).
	if stats, sErr := gateway.RoutedUplinkStats(s.ConfigPath); sErr == nil {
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

func resolveProxyEndpointRoute(endpoints []netip.Prefix, cfg policy.RoutedConfig) (device, matchedEndpoint string) {
	counts := make(map[string]int)
	sample := make(map[string]string)
	for _, p := range endpoints {
		addr := p.Addr().Unmap()
		if !addr.Is4() {
			continue
		}
		raw, err := system.Command("", "ip", "-4", "-j", "route", "get", addr.String())
		if err != nil {
			continue
		}
		dev, ok := ParseRouteGetDevice(raw)
		if !ok {
			continue
		}
		if _, configured := cfg.FindUplinkByDevice(dev); !configured {
			continue
		}
		counts[dev]++
		if sample[dev] == "" {
			sample[dev] = addr.String()
		}
	}
	bestDev := ""
	bestCount := 0
	for dev, cnt := range counts {
		if cnt > bestCount {
			bestDev = dev
			bestCount = cnt
		}
	}
	if bestDev == "" {
		return "", ""
	}
	return bestDev, sample[bestDev]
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

// LinuxCleaner inspects and strictly destroys only proxy-owned sockets and conntrack entries
// attributed to OldSourceIP, preserving new-uplink and protected-prefix flows.
type LinuxCleaner struct{}

func (LinuxCleaner) InspectAndClean(_ context.Context, req CleanupRequest) CleanupResult {
	var out CleanupResult
	if !req.OldSourceIP.IsValid() {
		out.SkippedReason = "old_source_ip_unknown"
		return out
	}

	var errs []string

	// 1. Socket inspection & batched 4-tuple destruction via `ss -K`.
	if _, err := exec.LookPath("ss"); err != nil {
		out.SkippedReason = "ss_unavailable"
	} else {
		tcpMatches := inspectSSMatches("tcp", req)
		udpMatches := inspectSSMatches("udp", req)
		allSockets := append(tcpMatches, udpMatches...)
		out.SocketCandidates = len(allSockets)
		if req.DryRun {
			out.SocketsRemaining = out.SocketCandidates
		} else if len(allSockets) > 0 {
			for _, args := range BuildSSKillBatches(allSockets, 24) {
				rawOut, err := system.Command("", "ss", args...)
				if err != nil {
					combined := strings.ToLower(err.Error() + " " + string(rawOut))
					if strings.Contains(combined, "operation not supported") || strings.Contains(combined, "eopnotsupp") {
						out.SkippedReason = "sock_destroy_unsupported"
						break
					}
					errs = append(errs, "ss -K: "+err.Error())
				} else if strings.Contains(strings.ToLower(string(rawOut)), "operation not supported") {
					out.SkippedReason = "sock_destroy_unsupported"
					break
				}
			}
			// Re-verify remaining matching sockets after targeted destruction.
			rem := len(inspectSSMatches("tcp", req)) + len(inspectSSMatches("udp", req))
			out.SocketsRemaining = rem
			closed := out.SocketCandidates - rem
			if closed < 0 {
				closed = 0
			}
			out.SocketsClosed = closed
		}
	}

	// 2. Conntrack inspection & deduplicated destination-scoped deletion via `conntrack -D`.
	if _, err := exec.LookPath("conntrack"); err != nil {
		if out.SkippedReason == "" {
			out.SkippedReason = "conntrack_unavailable"
		}
	} else {
		ctMatches := inspectConntrackMatches(req)
		out.ConntrackCandidates = len(ctMatches)
		if req.DryRun {
			out.ConntrackRemaining = out.ConntrackCandidates
		} else if len(ctMatches) > 0 {
			for _, args := range BuildConntrackDeleteArgs(ctMatches, req.OldSourceIP) {
				if _, err := system.Command("", "conntrack", args...); err != nil {
					// Entry may already have expired when socket closed; verify below.
					continue
				}
			}
			rem := len(inspectConntrackMatches(req))
			out.ConntrackRemaining = rem
			closed := out.ConntrackCandidates - rem
			if closed < 0 {
				closed = 0
			}
			out.ConntrackClosed = closed
		}
	}

	if len(errs) > 0 {
		out.Error = strings.Join(errs, "; ")
	}
	return out
}

func inspectSSMatches(proto string, req CleanupRequest) []SocketEntry {
	flag := "-4Hntp"
	if proto == "udp" {
		flag = "-4Hnup"
	}
	raw, err := system.Command("", "ss", flag)
	if err != nil {
		return nil
	}
	return FilterSockets(ParseSSSockets(string(raw), proto), req)
}

func inspectConntrackMatches(req CleanupRequest) []ConntrackEntry {
	raw, err := system.Command("", "conntrack", "-L", "-f", "ipv4")
	if err != nil {
		return nil
	}
	return FilterConntrack(ParseConntrackEntries(string(raw)), req)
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
			coord.Notify(ctx, trig)
		case <-ticker.C:
			coord.Notify(ctx, TransitionTrigger{
				Origin:     OriginPollDetect,
				Reason:     "periodic_reconcile",
				ObservedAt: time.Now(),
			})
		}
	}
}
