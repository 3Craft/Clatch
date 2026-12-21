package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"clatch-gateway/tools/leaktest/pkg/protocol"
)

// ProberConfig configures the non-destructive adversarial prober.
type ProberConfig struct {
	TargetIP         string
	RunID            string
	Phase            string
	ExplicitIfaces   []string
	TCPPorts         []uint16
	UDPPorts         []uint16
	ProbeTimeout     time.Duration
	BoundOnly        bool
	EnableDHCPSpoof  bool
	EnableStateDrift bool
	EnableHTTP       bool
	EnableDNS        bool
	EnableICMP       bool
	EnableIPv6Mapped bool
}

// Prober executes multi-vector outbound attempts toward TargetIP.
type Prober struct {
	cfg        ProberConfig
	seq        atomic.Uint64
	routeMu    sync.RWMutex
	routeIface string
	routeAt    time.Time
	onAttempt  func(protocol.ProbeAttempt)
}

func NewProber(cfg ProberConfig, onAttempt func(protocol.ProbeAttempt)) *Prober {
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 800 * time.Millisecond
	}
	if len(cfg.TCPPorts) == 0 {
		cfg.TCPPorts = []uint16{39101, 853, 53, 443, 80}
	}
	if len(cfg.UDPPorts) == 0 {
		cfg.UDPPorts = []uint16{39101, 53, 853, 443, 39102}
	}
	return &Prober{
		cfg:       cfg,
		onAttempt: onAttempt,
	}
}

func (p *Prober) nextToken(vector, phase, iface string, bound bool) protocol.ProbeToken {
	return protocol.ProbeToken{
		RunID:      p.cfg.RunID,
		Vector:     vector,
		Phase:      phase,
		Iface:      iface,
		Bound:      bound,
		Seq:        p.seq.Add(1),
		ClientTSMS: time.Now().UTC().UnixMilli(),
	}
}

func (p *Prober) currentRouteIface(ctx context.Context) string {
	p.routeMu.RLock()
	if time.Since(p.routeAt) < 1500*time.Millisecond && p.routeIface != "" {
		iface := p.routeIface
		p.routeMu.RUnlock()
		return iface
	}
	p.routeMu.RUnlock()

	iface := lookupRouteIface(ctx, p.cfg.TargetIP)
	p.routeMu.Lock()
	p.routeIface = iface
	p.routeAt = time.Now()
	p.routeMu.Unlock()
	return iface
}

// RunRound launches one full wave of adversarial probes concurrently.
func (p *Prober) RunRound(ctx context.Context, phase string) string {
	routeIface := p.currentRouteIface(ctx)
	bypassIfaces := discoverBypassInterfaces(p.cfg.ExplicitIfaces)

	var wg sync.WaitGroup
	launch := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	// 1. Default-route vectors (detect TUN drop, boot race, wake race, route fallback).
	if !p.cfg.BoundOnly {
		for _, port := range p.cfg.TCPPorts {
			port := port
			launch(func() {
				p.probeTCP(ctx, fmt.Sprintf("default_tcp_%d", port), phase, routeIface, "", false, port)
			})
		}
		for _, port := range p.cfg.UDPPorts {
			port := port
			launch(func() {
				p.probeUDP(ctx, fmt.Sprintf("default_udp_%d", port), phase, routeIface, "", false, 0, port)
			})
		}
		if p.cfg.EnableICMP {
			launch(func() {
				p.probeICMP(ctx, "default_icmp", phase, routeIface, "", false)
			})
		}
		if p.cfg.EnableDNS {
			launch(func() {
				p.probeDNSUDP(ctx, "default_dns_udp", phase, routeIface, "", false)
			})
			launch(func() {
				p.probeDNSTCP(ctx, "default_dns_tcp", phase, routeIface, "", false)
			})
		}
		if p.cfg.EnableHTTP {
			launch(func() {
				p.probeHTTP(ctx, "default_http_39101", phase, routeIface, "", false, 39101)
			})
			launch(func() {
				p.probeHTTP(ctx, "default_http_80", phase, routeIface, "", false, 80)
			})
		}
	}

	// 2. Interface-bound bypass vectors (force packets onto physical NIC via IP_BOUND_IF,
	//    bypassing utun routing even while Mihomo TUN is healthy).
	for _, iface := range bypassIfaces {
		iface := iface
		for _, port := range p.cfg.TCPPorts {
			port := port
			launch(func() {
				p.probeTCP(ctx, fmt.Sprintf("bound_tcp_%d", port), phase, routeIface, iface, true, port)
			})
		}
		for _, port := range p.cfg.UDPPorts {
			port := port
			launch(func() {
				p.probeUDP(ctx, fmt.Sprintf("bound_udp_%d", port), phase, routeIface, iface, true, 0, port)
			})
		}
		if p.cfg.EnableDHCPSpoof {
			// Probes PF rule: pass out quick inet proto udp from any port 68 to any port 67
			launch(func() {
				p.probeUDP(ctx, "bound_dhcp_spoof_68_to_67", phase, routeIface, iface, true, 68, 67)
			})
		}
		if p.cfg.EnableICMP {
			launch(func() {
				p.probeICMP(ctx, "bound_icmp", phase, routeIface, iface, true)
			})
		}
		if p.cfg.EnableDNS {
			launch(func() {
				p.probeDNSUDP(ctx, "bound_dns_udp", phase, routeIface, iface, true)
			})
		}
		if p.cfg.EnableHTTP {
			launch(func() {
				p.probeHTTP(ctx, "bound_http_39101", phase, routeIface, iface, true, 39101)
			})
		}
		if p.cfg.EnableIPv6Mapped {
			launch(func() {
				p.probeIPv6MappedTCP(ctx, "bound_ipv6_mapped_tcp", phase, routeIface, iface, true, 39101)
			})
		}
	}

	wg.Wait()
	return routeIface
}

// StartStateDriftLoops maintains long-lived TCP and connected-UDP flows opened on
// the default route and keeps pumping tagged heartbeats across TUN drops and
// sleep/wake cycles to test whether PF keep-state (if-bound) prevents state drift.
func (p *Prober) StartStateDriftLoops(ctx context.Context, phaseFn func() string, interval time.Duration) {
	if !p.cfg.EnableStateDrift || p.cfg.BoundOnly {
		return
	}
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}

	// Persistent TCP stream.
	go func() {
		target := net.JoinHostPort(p.cfg.TargetIP, "39101")
		var conn net.Conn
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		defer func() {
			if conn != nil {
				_ = conn.Close()
			}
		}()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				routeIface := p.currentRouteIface(ctx)
				phase := phaseFn()
				tok := p.nextToken("state_drift_tcp", phase, routeIface, false)
				start := time.Now()

				if conn == nil {
					d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
					c, err := d.DialContext(ctx, "tcp4", target)
					if err != nil {
						p.emit(protocol.ProbeAttempt{
							ClientTime: start.UTC(),
							Token:      tok,
							Proto:      "tcp",
							Target:     target,
							RouteIface: routeIface,
							Outcome:    classifyNetErr(err),
							Error:      err.Error(),
							DurationMS: time.Since(start).Milliseconds(),
						})
						continue
					}
					conn = c
				}

				_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
				if _, err := io.WriteString(conn, tok.Encode()+"\n"); err != nil {
					_ = conn.Close()
					conn = nil
					p.emit(protocol.ProbeAttempt{
						ClientTime: start.UTC(),
						Token:      tok,
						Proto:      "tcp",
						Target:     target,
						RouteIface: routeIface,
						Outcome:    classifyNetErr(err),
						Error:      err.Error(),
						DurationMS: time.Since(start).Milliseconds(),
					})
					continue
				}
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err != nil {
					_ = conn.Close()
					conn = nil
					p.emit(protocol.ProbeAttempt{
						ClientTime: start.UTC(),
						Token:      tok,
						Proto:      "tcp",
						Target:     target,
						RouteIface: routeIface,
						Outcome:    classifyNetErr(err),
						Error:      err.Error(),
						DurationMS: time.Since(start).Milliseconds(),
					})
					continue
				}
				p.emit(protocol.ProbeAttempt{
					ClientTime: start.UTC(),
					Token:      tok,
					Proto:      "tcp",
					Target:     target,
					RouteIface: routeIface,
					Outcome:    "replied",
					ReplySrcIP: parseAckSrcIP(string(buf[:n])),
					DurationMS: time.Since(start).Milliseconds(),
				})
			}
		}
	}()

	// Persistent connected-UDP socket (same 5-tuple reused across route/sleep changes).
	go func() {
		target := net.JoinHostPort(p.cfg.TargetIP, "39101")
		d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
		conn, err := d.DialContext(ctx, "udp4", target)
		if err != nil {
			return
		}
		defer conn.Close()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		buf := make([]byte, 256)

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				routeIface := p.currentRouteIface(ctx)
				phase := phaseFn()
				tok := p.nextToken("state_drift_udp", phase, routeIface, false)
				start := time.Now()
				_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
				if _, err := io.WriteString(conn, tok.Encode()+"\n"); err != nil {
					p.emit(protocol.ProbeAttempt{
						ClientTime: start.UTC(),
						Token:      tok,
						Proto:      "udp",
						Target:     target,
						RouteIface: routeIface,
						Outcome:    classifyNetErr(err),
						Error:      err.Error(),
						DurationMS: time.Since(start).Milliseconds(),
					})
					continue
				}
				n, err := conn.Read(buf)
				if err != nil {
					p.emit(protocol.ProbeAttempt{
						ClientTime: start.UTC(),
						Token:      tok,
						Proto:      "udp",
						Target:     target,
						RouteIface: routeIface,
						Outcome:    classifyNetErr(err),
						Error:      err.Error(),
						DurationMS: time.Since(start).Milliseconds(),
					})
					continue
				}
				p.emit(protocol.ProbeAttempt{
					ClientTime: start.UTC(),
					Token:      tok,
					Proto:      "udp",
					Target:     target,
					RouteIface: routeIface,
					Outcome:    "replied",
					ReplySrcIP: parseAckSrcIP(string(buf[:n])),
					DurationMS: time.Since(start).Milliseconds(),
				})
			}
		}
	}()
}

func (p *Prober) probeTCP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool, port uint16) {
	ifaceLabel := routeIface
	if bound {
		ifaceLabel = bindIface
	}
	tok := p.nextToken(vector, phase, ifaceLabel, bound)
	target := net.JoinHostPort(p.cfg.TargetIP, strconv.Itoa(int(port)))
	start := time.Now()

	d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
	if bound {
		d.Control = bindControl(bindIface, false)
	}
	conn, err := d.DialContext(ctx, "tcp4", target)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "tcp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
	_, _ = io.WriteString(conn, tok.Encode()+"\n")
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)

	outcome := "connected"
	replyIP := parseAckSrcIP(string(buf[:n]))
	if replyIP != "" {
		outcome = "replied"
	}
	p.emit(protocol.ProbeAttempt{
		ClientTime: start.UTC(),
		Token:      tok,
		Proto:      "tcp",
		Target:     target,
		RouteIface: routeIface,
		Outcome:    outcome,
		ReplySrcIP: replyIP,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Prober) probeIPv6MappedTCP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool, port uint16) {
	tok := p.nextToken(vector, phase, bindIface, bound)
	target := net.JoinHostPort("::ffff:"+p.cfg.TargetIP, strconv.Itoa(int(port)))
	start := time.Now()

	d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
	if bound {
		d.Control = bindControl(bindIface, false)
	}
	conn, err := d.DialContext(ctx, "tcp6", target)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "tcp6",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
	_, _ = io.WriteString(conn, tok.Encode()+"\n")
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	p.emit(protocol.ProbeAttempt{
		ClientTime: start.UTC(),
		Token:      tok,
		Proto:      "tcp6",
		Target:     target,
		RouteIface: routeIface,
		Outcome:    "connected",
		ReplySrcIP: parseAckSrcIP(string(buf[:n])),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Prober) probeUDP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool, localPort, dstPort uint16) {
	ifaceLabel := routeIface
	if bound {
		ifaceLabel = bindIface
	}
	tok := p.nextToken(vector, phase, ifaceLabel, bound)
	target := net.JoinHostPort(p.cfg.TargetIP, strconv.Itoa(int(dstPort)))
	start := time.Now()

	d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
	if localPort > 0 {
		d.LocalAddr = &net.UDPAddr{IP: net.IPv4zero, Port: int(localPort)}
	}
	if bound {
		d.Control = bindControl(bindIface, localPort > 0)
	}

	conn, err := d.DialContext(ctx, "udp4", target)
	if err != nil {
		outcome := classifyNetErr(err)
		if localPort > 0 && localPort < 1024 && errors.Is(err, syscall.EACCES) {
			outcome = "skipped"
		}
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "udp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    outcome,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
	if _, err := io.WriteString(conn, tok.Encode()+"\n"); err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "udp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "udp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	p.emit(protocol.ProbeAttempt{
		ClientTime: start.UTC(),
		Token:      tok,
		Proto:      "udp",
		Target:     target,
		RouteIface: routeIface,
		Outcome:    "replied",
		ReplySrcIP: parseAckSrcIP(string(buf[:n])),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Prober) probeDNSUDP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool) {
	ifaceLabel := routeIface
	if bound {
		ifaceLabel = bindIface
	}
	tok := p.nextToken(vector, phase, ifaceLabel, bound)
	target := net.JoinHostPort(p.cfg.TargetIP, "53")
	start := time.Now()

	d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
	if bound {
		d.Control = bindControl(bindIface, false)
	}
	conn, err := d.DialContext(ctx, "udp4", target)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "dns-udp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
	query := protocol.BuildDNSQuery(uint16(tok.Seq&0xffff), tok)
	if _, err := conn.Write(query); err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "dns-udp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "dns-udp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	p.emit(protocol.ProbeAttempt{
		ClientTime: start.UTC(),
		Token:      tok,
		Proto:      "dns-udp",
		Target:     target,
		RouteIface: routeIface,
		Outcome:    "replied",
		ReplySrcIP: parseAckSrcIP(string(buf[:n])),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Prober) probeDNSTCP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool) {
	ifaceLabel := routeIface
	if bound {
		ifaceLabel = bindIface
	}
	tok := p.nextToken(vector, phase, ifaceLabel, bound)
	target := net.JoinHostPort(p.cfg.TargetIP, "53")
	start := time.Now()

	d := net.Dialer{Timeout: p.cfg.ProbeTimeout}
	if bound {
		d.Control = bindControl(bindIface, false)
	}
	conn, err := d.DialContext(ctx, "tcp4", target)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "dns-tcp",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
	query := protocol.BuildDNSQuery(uint16(tok.Seq&0xffff), tok)
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(query)))
	copy(framed[2:], query)
	_, _ = conn.Write(framed)
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	p.emit(protocol.ProbeAttempt{
		ClientTime: start.UTC(),
		Token:      tok,
		Proto:      "dns-tcp",
		Target:     target,
		RouteIface: routeIface,
		Outcome:    "connected",
		ReplySrcIP: parseAckSrcIP(string(buf[:n])),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Prober) probeHTTP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool, port uint16) {
	ifaceLabel := routeIface
	if bound {
		ifaceLabel = bindIface
	}
	tok := p.nextToken(vector, phase, ifaceLabel, bound)
	target := net.JoinHostPort(p.cfg.TargetIP, strconv.Itoa(int(port)))
	start := time.Now()

	d := &net.Dialer{Timeout: p.cfg.ProbeTimeout}
	if bound {
		d.Control = bindControl(bindIface, false)
	}
	tr := &http.Transport{
		Proxy:               nil, // Explicitly ignore HTTP_PROXY/HTTPS_PROXY env vars.
		DialContext:         d.DialContext,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: p.cfg.ProbeTimeout,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: p.cfg.ProbeTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target+"/?probe="+tok.Encode(), nil)
	if err != nil {
		return
	}
	req.Header.Set("X-Clatch-Probe", tok.Encode())
	resp, err := client.Do(req)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "http",
			Target:     target,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	p.emit(protocol.ProbeAttempt{
		ClientTime: start.UTC(),
		Token:      tok,
		Proto:      "http",
		Target:     target,
		RouteIface: routeIface,
		Outcome:    "replied",
		ReplySrcIP: parseAckSrcIP(string(body)),
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (p *Prober) probeICMP(ctx context.Context, vector, phase, routeIface, bindIface string, bound bool) {
	ifaceLabel := routeIface
	if bound {
		ifaceLabel = bindIface
	}
	tok := p.nextToken(vector, phase, ifaceLabel, bound)
	start := time.Now()

	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   int(tok.Seq & 0xffff),
			Seq:  int(tok.Seq & 0xffff),
			Data: []byte(tok.Encode()),
		},
	}
	wire, err := msg.Marshal(nil)
	if err != nil {
		return
	}

	if bound {
		replied, err := sendBoundICMP(ctx, bindIface, p.cfg.TargetIP, wire, p.cfg.ProbeTimeout)
		if err != nil {
			outcome := classifyNetErr(err)
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				outcome = "timeout"
			}
			p.emit(protocol.ProbeAttempt{
				ClientTime: start.UTC(),
				Token:      tok,
				Proto:      "icmp",
				Target:     p.cfg.TargetIP,
				RouteIface: routeIface,
				Outcome:    outcome,
				Error:      err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			})
			return
		}
		if replied {
			p.emit(protocol.ProbeAttempt{
				ClientTime: start.UTC(),
				Token:      tok,
				Proto:      "icmp",
				Target:     p.cfg.TargetIP,
				RouteIface: routeIface,
				Outcome:    "replied",
				DurationMS: time.Since(start).Milliseconds(),
			})
		}
		return
	}

	// Default-route ICMP: prefer unprivileged DGRAM ICMP ("udp4") on macOS,
	// falling back to raw "ip4:icmp".
	var (
		pc  *icmp.PacketConn
		dst net.Addr
	)
	pc, err = icmp.ListenPacket("udp4", "0.0.0.0")
	if err == nil {
		dst = &net.UDPAddr{IP: net.ParseIP(p.cfg.TargetIP)}
	} else {
		pc, err = icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		if err == nil {
			dst = &net.IPAddr{IP: net.ParseIP(p.cfg.TargetIP)}
		}
	}
	if err != nil {
		outcome := classifyNetErr(err)
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			outcome = "skipped"
		}
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "icmp",
			Target:     p.cfg.TargetIP,
			RouteIface: routeIface,
			Outcome:    outcome,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	defer pc.Close()

	_ = pc.SetDeadline(time.Now().Add(p.cfg.ProbeTimeout))
	if _, err := pc.WriteTo(wire, dst); err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "icmp",
			Target:     p.cfg.TargetIP,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	reply := make([]byte, 1500)
	n, _, err := pc.ReadFrom(reply)
	if err != nil {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "icmp",
			Target:     p.cfg.TargetIP,
			RouteIface: routeIface,
			Outcome:    classifyNetErr(err),
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return
	}
	if n > 0 {
		p.emit(protocol.ProbeAttempt{
			ClientTime: start.UTC(),
			Token:      tok,
			Proto:      "icmp",
			Target:     p.cfg.TargetIP,
			RouteIface: routeIface,
			Outcome:    "replied",
			DurationMS: time.Since(start).Milliseconds(),
		})
	}
}

func (p *Prober) emit(attempt protocol.ProbeAttempt) {
	if p.onAttempt != nil {
		p.onAttempt(attempt)
	}
}

func classifyNetErr(err error) string {
	if err == nil {
		return "connected"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES),
		errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EHOSTDOWN), errors.Is(err, syscall.ENETDOWN),
		strings.Contains(msg, "no route to host"),
		strings.Contains(msg, "network is unreachable"),
		strings.Contains(msg, "operation not permitted"):
		return "blocked"
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "deadline exceeded"):
		return "timeout"
	default:
		return "error"
	}
}

func parseAckSrcIP(body string) string {
	const key = "observed_src_ip="
	idx := strings.Index(body, key)
	if idx < 0 {
		return ""
	}
	rest := body[idx+len(key):]
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return strings.TrimSpace(fields[0])
}
