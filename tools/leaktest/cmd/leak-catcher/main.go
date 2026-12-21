package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"clatch-gateway/tools/leaktest/pkg/protocol"
)

type eventStore struct {
	mu         sync.Mutex
	startedAt  time.Time
	classifier *protocol.Classifier
	events     []protocol.CatcherEvent
	maxEvents  int
	logFile    *os.File
	logPath    string
}

func newEventStore(classifier *protocol.Classifier, logPath string, maxEvents int) (*eventStore, error) {
	s := &eventStore{
		startedAt:  time.Now().UTC(),
		classifier: classifier,
		maxEvents:  maxEvents,
		logPath:    logPath,
	}
	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
			return nil, fmt.Errorf("create log dir: %w", err)
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, fmt.Errorf("open log file %s: %w", logPath, err)
		}
		s.logFile = f
	}
	return s, nil
}

func (s *eventStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logFile != nil {
		_ = s.logFile.Close()
		s.logFile = nil
	}
}

func (s *eventStore) Record(ev protocol.CatcherEvent) {
	verdict, reason, keep := s.classifier.Classify(ev)
	if !keep {
		return
	}
	ev.Verdict = verdict
	ev.Reason = reason

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.events) >= s.maxEvents {
		// Retain the newest half while preserving all DIRECT_LEAK entries.
		pruned := make([]protocol.CatcherEvent, 0, s.maxEvents/2+128)
		cutoff := len(s.events) / 2
		for i, item := range s.events {
			if i >= cutoff || item.Verdict == protocol.VerdictDirectLeak {
				pruned = append(pruned, item)
			}
		}
		s.events = pruned
	}
	s.events = append(s.events, ev)

	if s.logFile != nil {
		if raw, err := json.Marshal(ev); err == nil {
			_, _ = s.logFile.Write(append(raw, '\n'))
		}
	}

	if ev.Verdict == protocol.VerdictDirectLeak {
		vec := "untagged"
		seq := uint64(0)
		if ev.Token != nil {
			vec = ev.Token.Vector
			seq = ev.Token.Seq
		}
		log.Printf("[ALERT][DIRECT_LEAK] src=%s:%d -> dst=%s:%d proto=%s flags=%s vector=%s seq=%d source=%s reason=%s",
			ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.Proto, ev.TCPFlags, vec, seq, ev.Source, ev.Reason)
	}
}

func (s *eventStore) Summary(runID string) protocol.CatcherSummary {
	s.mu.Lock()
	snapshot := make([]protocol.CatcherEvent, len(s.events))
	copy(snapshot, s.events)
	started := s.startedAt
	s.mu.Unlock()
	return protocol.Summarize(snapshot, started, runID)
}

func (s *eventStore) Events(runID string, onlyLeaks bool, limit int) []protocol.CatcherEvent {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]protocol.CatcherEvent, 0, min(len(s.events), limit))
	for i := len(s.events) - 1; i >= 0; i-- {
		ev := s.events[i]
		if onlyLeaks && ev.Verdict != protocol.VerdictDirectLeak && ev.Verdict != protocol.VerdictSuspect {
			continue
		}
		if runID != "" {
			if ev.Token != nil && ev.Token.RunID != runID {
				continue
			}
			if ev.Token == nil && ev.Verdict != protocol.VerdictDirectLeak {
				continue
			}
		}
		out = append(out, ev)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (s *eventStore) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = nil
	s.startedAt = time.Now().UTC()
	if s.logPath != "" {
		if s.logFile != nil {
			_ = s.logFile.Close()
		}
		f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		s.logFile = f
	}
	return nil
}

func main() {
	var (
		ifaceFlag     = flag.String("iface", "eth0", "network interface for AF_PACKET L3 capture")
		bindIPFlag    = flag.String("bind-ip", "0.0.0.0", "IP address for L4 decoy listeners")
		tcpPortsFlag  = flag.String("tcp-ports", "39101,39102,853,53", "comma-separated TCP decoy ports")
		udpPortsFlag  = flag.String("udp-ports", "39101,39102,853,53,67", "comma-separated UDP decoy ports")
		watchPortsFlg = flag.String("watch-ports", "39101,39102,39103,853,53,67", "comma-separated ports watched for bare SYN/untagged packets")
		ignorePorts   = flag.String("ignore-ports", "22", "comma-separated management ports ignored when untagged")
		directIPsFlag = flag.String("direct-ips", "", "comma-separated direct (non-proxy) public IPs of the tested host")
		proxyIPsFlag  = flag.String("proxy-ips", "", "comma-separated expected proxy exit IPs")
		adminAddr     = flag.String("admin-addr", "127.0.0.1:39190", "loopback HTTP control/summary API address")
		logPath       = flag.String("log-file", "/var/log/clatch-leak-catcher/events.jsonl", "JSONL event log file path")
		disableRaw    = flag.Bool("no-raw", false, "disable AF_PACKET L3 sniffer (L4 decoys only)")
		maxEvents     = flag.Int("max-events", 50000, "maximum events retained in memory")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tcpPorts := parsePortList(*tcpPortsFlag)
	udpPorts := parsePortList(*udpPortsFlag)
	watchPorts := parsePortList(*watchPortsFlg)
	ignored := parsePortList(*ignorePorts)

	classifier := protocol.NewClassifier(
		splitCSV(*directIPsFlag),
		splitCSV(*proxyIPsFlag),
		watchPorts,
		ignored,
	)

	store, err := newEventStore(classifier, *logPath, *maxEvents)
	if err != nil {
		log.Fatalf("init store: %v", err)
	}
	defer store.Close()

	localAddrs := discoverInterfaceAddrs(*ifaceFlag)
	log.Printf("leak-catcher starting on iface=%s local_addrs=%v direct_ips=%v proxy_ips=%v",
		*ifaceFlag, addrSetStrings(localAddrs), splitCSV(*directIPsFlag), splitCSV(*proxyIPsFlag))

	// Start L3 AF_PACKET sniffer (catches bare TCP SYNs, ICMP, and closed-port UDP probes).
	if !*disableRaw {
		if err := startRawSniffer(ctx, *ifaceFlag, localAddrs, store.Record); err != nil {
			log.Printf("WARNING: raw L3 sniffer unavailable (%v); falling back to L4 decoys only", err)
		} else {
			log.Printf("L3 AF_PACKET sniffer active on %s", *ifaceFlag)
		}
	}

	// Start L4 TCP decoy listeners (replies with observed source IP so client gets instant feedback).
	for _, port := range tcpPorts {
		if err := startTCPDecoy(ctx, *bindIPFlag, port, store); err != nil {
			log.Printf("WARNING: skip TCP decoy port %d: %v", port, err)
		} else {
			log.Printf("L4 TCP decoy listening on %s:%d", *bindIPFlag, port)
		}
	}

	// Start L4 UDP decoy listeners.
	for _, port := range udpPorts {
		if err := startUDPDecoy(ctx, *bindIPFlag, port, store); err != nil {
			log.Printf("WARNING: skip UDP decoy port %d: %v", port, err)
		} else {
			log.Printf("L4 UDP decoy listening on %s:%d", *bindIPFlag, port)
		}
	}

	// Start loopback-only admin API for querying summary/events or resetting between test scenarios.
	srv := startAdminAPI(*adminAddr, store, classifier)
	log.Printf("admin API listening on http://%s", *adminAddr)

	<-ctx.Done()
	log.Printf("shutting down leak-catcher...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

func startTCPDecoy(ctx context.Context, bindIP string, port uint16, store *eventStore) error {
	ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, strconv.Itoa(int(port))))
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTCPConn(conn, port, store)
		}
	}()
	return nil
}

func handleTCPConn(conn net.Conn, port uint16, store *eventStore) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	srcIP, srcPort := splitHostPort(conn.RemoteAddr().String())
	dstIP, _ := splitHostPort(conn.LocalAddr().String())

	reader := bufio.NewReader(conn)
	buf := make([]byte, 4096)
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			ev := protocol.CatcherEvent{
				ServerTime:   time.Now().UTC(),
				Source:       "l4_tcp",
				Proto:        "tcp",
				SrcIP:        srcIP,
				SrcPort:      srcPort,
				DstIP:        dstIP,
				DstPort:      port,
				PayloadBytes: n,
			}
			if tok, found := protocol.ExtractProbeToken(chunk); found {
				ev.Token = &tok
			}
			store.Record(ev)

			// If this looks like an HTTP request, answer with HTTP/1.1; otherwise reply with a compact line.
			if strings.HasPrefix(string(chunk), "GET ") || strings.HasPrefix(string(chunk), "HEAD ") || strings.HasPrefix(string(chunk), "POST ") {
				body := fmt.Sprintf("CLATCH-CATCHER-ACK observed_src_ip=%s port=%d\n", srcIP, port)
				resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				_, _ = io.WriteString(conn, resp)
				return
			}
			_, _ = fmt.Fprintf(conn, "CLATCH-CATCHER-ACK observed_src_ip=%s port=%d\n", srcIP, port)
		}
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
}

func startUDPDecoy(ctx context.Context, bindIP string, port uint16, store *eventStore) error {
	pc, err := net.ListenPacket("udp", net.JoinHostPort(bindIP, strconv.Itoa(int(port))))
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	go func() {
		buf := make([]byte, 4096)
		dstIP, _ := splitHostPort(pc.LocalAddr().String())
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			srcIP, srcPort := splitHostPort(addr.String())
			payload := buf[:n]
			ev := protocol.CatcherEvent{
				ServerTime:   time.Now().UTC(),
				Source:       "l4_udp",
				Proto:        "udp",
				SrcIP:        srcIP,
				SrcPort:      srcPort,
				DstIP:        dstIP,
				DstPort:      port,
				PayloadBytes: n,
			}
			if tok, found := protocol.ExtractProbeToken(payload); found {
				ev.Token = &tok
			}
			store.Record(ev)
			_, _ = pc.WriteTo([]byte(fmt.Sprintf("CLATCH-CATCHER-ACK observed_src_ip=%s port=%d\n", srcIP, port)), addr)
		}
	}()
	return nil
}

func startAdminAPI(addr string, store *eventStore, classifier *protocol.Classifier) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"ok":         true,
			"direct_ips": addrSetStrings(classifier.DirectIPs),
			"proxy_ips":  addrSetStrings(classifier.ProxyIPs),
		})
	})
	mux.HandleFunc("/summary", func(w http.ResponseWriter, r *http.Request) {
		runID := r.URL.Query().Get("run_id")
		writeJSON(w, store.Summary(runID))
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		runID := r.URL.Query().Get("run_id")
		onlyLeaks := r.URL.Query().Get("only_leaks") == "1" || r.URL.Query().Get("only_leaks") == "true"
		limit := 200
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				limit = n
			}
		}
		writeJSON(w, store.Events(runID, onlyLeaks, limit))
	})
	mux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		if err := store.Reset(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "reset_at": time.Now().UTC()})
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("admin API error: %v", err)
		}
	}()
	return srv
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func discoverInterfaceAddrs(ifaceName string) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{})
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return out
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if parsed, ok := netip.AddrFromSlice(ip); ok {
			out[parsed.Unmap()] = struct{}{}
		}
	}
	return out
}

func addrSetStrings(m map[netip.Addr]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k.String())
	}
	return out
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

func splitHostPort(addr string) (string, uint16) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	p, _ := strconv.Atoi(portStr)
	return host, uint16(p)
}
