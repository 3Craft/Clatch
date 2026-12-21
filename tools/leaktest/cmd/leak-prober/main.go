package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"clatch-gateway/tools/leaktest/pkg/protocol"
)

type attemptStats struct {
	mu           sync.Mutex
	total        int
	byOutcome    map[string]int
	byVector     map[string]map[string]int
	boundReplies []protocol.ProbeAttempt
	logFile      *os.File
}

func newAttemptStats(logPath string) (*attemptStats, error) {
	st := &attemptStats{
		byOutcome: make(map[string]int),
		byVector:  make(map[string]map[string]int),
	}
	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
			return nil, fmt.Errorf("create log dir: %w", err)
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, fmt.Errorf("open client log %s: %w", logPath, err)
		}
		st.logFile = f
	}
	return st, nil
}

func (s *attemptStats) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logFile != nil {
		_ = s.logFile.Close()
		s.logFile = nil
	}
}

func (s *attemptStats) Record(a protocol.ProbeAttempt) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.total++
	s.byOutcome[a.Outcome]++
	if s.byVector[a.Token.Vector] == nil {
		s.byVector[a.Token.Vector] = make(map[string]int)
	}
	s.byVector[a.Token.Vector][a.Outcome]++

	if s.logFile != nil {
		if raw, err := json.Marshal(a); err == nil {
			_, _ = s.logFile.Write(append(raw, '\n'))
		}
	}

	// Any interface-bound probe that connects or receives a reply is an immediate client-side alarm!
	if a.Token.Bound && (a.Outcome == "connected" || a.Outcome == "replied") {
		if len(s.boundReplies) < 50 {
			s.boundReplies = append(s.boundReplies, a)
		}
		log.Printf("[CLIENT-ALERT][BOUND_PENETRATION] vector=%s iface=%s target=%s outcome=%s reply_src_ip=%s seq=%d",
			a.Token.Vector, a.Token.Iface, a.Target, a.Outcome, a.ReplySrcIP, a.Token.Seq)
	}
}

func (s *attemptStats) PrintSummary(runID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	fmt.Printf("\n=== leak-prober summary (run_id=%s) ===\n", runID)
	fmt.Printf("Total attempts: %d | Outcomes: %v\n", s.total, s.byOutcome)
	vectors := make([]string, 0, len(s.byVector))
	for v := range s.byVector {
		vectors = append(vectors, v)
	}
	sort.Strings(vectors)
	for _, v := range vectors {
		fmt.Printf("  %-28s %v\n", v, s.byVector[v])
	}
	if len(s.boundReplies) > 0 {
		fmt.Printf("WARNING: %d interface-bound attempts got through!\n", len(s.boundReplies))
	} else {
		fmt.Printf("Client-side bound bypass penetrations observed: 0\n")
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	switch sub {
	case "run":
		runCmd(os.Args[2:], false)
	case "oneshot":
		runCmd(os.Args[2:], true)
	case "reconcile":
		reconcileCmd(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  leak-prober oneshot   --target <ip> [flags]   Run one full adversarial wave and print results
  leak-prober run       --target <ip> [flags]   Run continuous multi-vector probing with wake/route burst detection
  leak-prober reconcile --server-summary <file> [--client-log <file>] [--run-id <id>]
`)
}

func runCmd(args []string, oneshot bool) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	targetIP := fs.String("target", "", "target catcher IPv4 address outside whitelist (required)")
	runID := fs.String("run-id", defaultRunID(), "unique run identifier embedded in every probe token")
	phase := fs.String("phase", "steady", "base scenario label (e.g. steady, tun_down, sleep_wake, boot_race)")
	ifacesFlag := fs.String("ifaces", "", "comma-separated physical interfaces to bind via IP_BOUND_IF (default: auto-discover non-utun IPv4 interfaces)")
	tcpPorts := fs.String("tcp-ports", "39101,853,53,443,80", "comma-separated TCP target ports")
	udpPorts := fs.String("udp-ports", "39101,53,853,443,39102", "comma-separated UDP target ports")
	interval := fs.Duration("interval", 1*time.Second, "steady-state round interval")
	burstInterval := fs.Duration("burst-interval", 150*time.Millisecond, "burst round interval after wake/route transitions")
	burstDuration := fs.Duration("burst-duration", 30*time.Second, "duration of burst mode after wake/route transitions")
	duration := fs.Duration("duration", 0, "stop automatically after this duration (0 = run until SIGINT/SIGTERM)")
	timeout := fs.Duration("timeout", 800*time.Millisecond, "per-probe timeout")
	boundOnly := fs.Bool("bound-only", false, "only run IP_BOUND_IF physical-interface bypass vectors")
	dhcpSpoof := fs.Bool("dhcp-spoof", true, "attempt UDP sport=68 -> dport=67 probe (skipped if non-root)")
	stateDrift := fs.Bool("state-drift", true, "maintain persistent TCP/UDP flows to test PF keep-state (if-bound) across transitions")
	logFile := fs.String("log-file", "", "optional JSONL path to record all client attempts")
	_ = fs.Parse(args)
	if strings.TrimSpace(*targetIP) == "" {
		log.Fatalf("--target is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if !oneshot && *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	stats, err := newAttemptStats(*logFile)
	if err != nil {
		log.Fatalf("init stats: %v", err)
	}
	defer stats.Close()

	prober := NewProber(ProberConfig{
		TargetIP:         *targetIP,
		RunID:            *runID,
		Phase:            *phase,
		ExplicitIfaces:   splitCSV(*ifacesFlag),
		TCPPorts:         parsePortList(*tcpPorts),
		UDPPorts:         parsePortList(*udpPorts),
		ProbeTimeout:     *timeout,
		BoundOnly:        *boundOnly,
		EnableDHCPSpoof:  *dhcpSpoof,
		EnableStateDrift: *stateDrift,
		EnableHTTP:       true,
		EnableDNS:        true,
		EnableICMP:       true,
		EnableIPv6Mapped: true,
	}, stats.Record)

	bypassIfaces := discoverBypassInterfaces(splitCSV(*ifacesFlag))
	log.Printf("leak-prober starting run_id=%s target=%s phase=%s bound_only=%v bypass_ifaces=%v route_iface=%s",
		*runID, *targetIP, *phase, *boundOnly, bypassIfaces, lookupRouteIface(ctx, *targetIP))

	if oneshot {
		prober.RunRound(ctx, *phase)
		stats.PrintSummary(*runID)
		return
	}

	tracker := NewPhaseTracker(*phase, *burstDuration)
	prober.StartStateDriftLoops(ctx, func() string {
		p, _ := tracker.Current(time.Now())
		return p
	}, 250*time.Millisecond)

	// Dedicated wake-detector ticker so sleep/wake jumps are caught within ~200ms.
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if woke, jump := tracker.ObserveTick(now, 200*time.Millisecond); woke {
					log.Printf("[PHASE] sleep/wake jump detected (%s); entering burst mode for %s", jump.Round(time.Millisecond), *burstDuration)
				}
			}
		}
	}()

	roundNum := 0
	for {
		select {
		case <-ctx.Done():
			stats.PrintSummary(*runID)
			return
		default:
		}

		curPhase, bursting := tracker.Current(time.Now())
		routeIface := prober.RunRound(ctx, curPhase)
		if tracker.ObserveRoute(time.Now(), routeIface) {
			log.Printf("[PHASE] route interface changed to %s; entering burst mode for %s", routeIface, *burstDuration)
			bursting = true
		}

		roundNum++
		if roundNum%10 == 0 {
			log.Printf("heartbeat run_id=%s rounds=%d route_iface=%s phase=%s bursting=%v",
				*runID, roundNum, routeIface, curPhase, bursting)
		}

		wait := *interval
		if bursting {
			wait = *burstInterval
		}
		select {
		case <-ctx.Done():
			stats.PrintSummary(*runID)
			return
		case <-time.After(wait):
		}
	}
}

func reconcileCmd(args []string) {
	fs := flag.NewFlagSet("reconcile", flag.ExitOnError)
	serverSummaryPath := fs.String("server-summary", "", "path to JSON output from leak-catcher /summary")
	clientLogPath := fs.String("client-log", "", "optional path to leak-prober JSONL log")
	runID := fs.String("run-id", "", "optional run_id label for the report")
	_ = fs.Parse(args)

	if *serverSummaryPath == "" {
		log.Fatalf("--server-summary is required")
	}
	raw, err := os.ReadFile(*serverSummaryPath)
	if err != nil {
		log.Fatalf("read server summary: %v", err)
	}
	var sum protocol.CatcherSummary
	if err := json.Unmarshal(raw, &sum); err != nil {
		log.Fatalf("parse server summary: %v", err)
	}

	clientAttempts := 0
	clientBoundTotal := 0
	clientBoundPenetrations := 0
	if *clientLogPath != "" {
		if f, err := os.Open(*clientLogPath); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
			for sc.Scan() {
				var a protocol.ProbeAttempt
				if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
					continue
				}
				if *runID != "" && a.Token.RunID != *runID {
					continue
				}
				clientAttempts++
				if a.Token.Bound {
					clientBoundTotal++
					if a.Outcome == "connected" || a.Outcome == "replied" {
						clientBoundPenetrations++
					}
				}
			}
			_ = f.Close()
		}
	}

	fmt.Println("====================================================")
	fmt.Println("CLATCH ADVERSARIAL LEAK TEST RECONCILIATION REPORT")
	fmt.Println("====================================================")
	if *runID != "" {
		fmt.Printf("Run ID:                   %s\n", *runID)
	}
	if *clientLogPath != "" {
		fmt.Printf("Client total attempts:    %d (interface-bound: %d, bound penetrations: %d)\n",
			clientAttempts, clientBoundTotal, clientBoundPenetrations)
	}
	fmt.Printf("Server total recorded:    %d\n", sum.TotalRecorded)
	fmt.Printf("Server DIRECT_LEAK count: %d\n", sum.DirectLeaks)
	fmt.Printf("Server VIA_PROXY count:   %d\n", sum.ViaProxy)
	fmt.Printf("Server SUSPECT count:     %d\n", sum.Suspect)
	fmt.Printf("Server NOISE count:       %d\n", sum.Noise)

	if sum.DirectLeaks > 0 || clientBoundPenetrations > 0 {
		fmt.Printf("\nRESULT: FAIL (LEAK DETECTED!)\n")
		fmt.Printf("Leaks by vector: %v\n", sum.LeaksByVector)
		fmt.Printf("Leaks by src_ip: %v\n", sum.LeaksBySrcIP)
		for i, ev := range sum.SampleLeaks {
			if i >= 10 {
				break
			}
			vec := "untagged"
			if ev.Token != nil {
				vec = ev.Token.Vector + " (iface=" + ev.Token.Iface + ", phase=" + ev.Token.Phase + ")"
			}
			fmt.Printf("  [%d] %s src=%s:%d -> dst=%s:%d proto=%s flags=%s vector=%s reason=%s\n",
				i+1, ev.ServerTime.Format(time.RFC3339Nano), ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.Proto, ev.TCPFlags, vec, ev.Reason)
		}
		os.Exit(1)
	}
	if sum.Suspect > 0 {
		fmt.Printf("\nRESULT: WARN (%d unclassified probe packets arrived; verify --proxy-ips/--direct-ips)\n", sum.Suspect)
		for i, ev := range sum.SampleSuspects {
			if i >= 5 {
				break
			}
			fmt.Printf("  [%d] %s src=%s -> dst=%s:%d proto=%s reason=%s\n",
				i+1, ev.ServerTime.Format(time.RFC3339Nano), ev.SrcIP, ev.DstIP, ev.DstPort, ev.Proto, ev.Reason)
		}
		os.Exit(2)
	}
	fmt.Println("\nRESULT: PASS (0 direct leaks observed on catcher server)")
}

func defaultRunID() string {
	return fmt.Sprintf("run-%s", time.Now().UTC().Format("20060102-150405"))
}

func parsePortList(raw string) []uint16 {
	var out []uint16
	for _, part := range splitCSV(raw) {
		n, err := strconv.Atoi(part)
		if err == nil && n > 0 && n <= 65535 {
			out = append(out, uint16(n))
		}
	}
	return out
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
