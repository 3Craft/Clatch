package handoff

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"clatch-gateway/internal/policy"
)

type failingConfirmation struct{ n int }

func (f *failingConfirmation) Snapshot(context.Context, string) (Snapshot, error) {
	f.n++
	switch f.n {
	case 1:
		return snapUSB(), nil
	case 2:
		return snapWANAfterUSBUnplug(), nil
	}
	return Snapshot{}, errors.New("route lookup failed")
}

func TestFailedConfirmationAndChangedIndexAbort(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{Mode: "active", HandoverConfirmed: true, PrimaryNetwork: "USB", BackupNetwork: "wan", ProxyEndpoints: []string{"198.51.100.10/32"}})
	for _, index := range []int{2, 11} {
		sn := &fakeSnapshotter{snap: snapUSB()}
		var source Snapshotter = sn
		if index == 2 {
			source = &failingConfirmation{}
		}
		cl := &fakeCleaner{}
		coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: source, Guard: &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: index}}, Cleaner: cl})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := coord.EstablishBaseline(t.Context()); err != nil {
			t.Fatal(err)
		}
		sn.set(snapWANAfterUSBUnplug())
		ev := coord.ProcessNow(t.Context(), 0, TransitionTrigger{})
		if ev == nil || ev.Action != "aborted_superseded" || len(cl.calls) != 0 {
			t.Fatalf("stale transition %+v, calls %v", ev, cl.calls)
		}
	}
}

func TestObserveUnprotectedStillReportsCandidates(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{Mode: "observe", HandoverConfirmed: true, PrimaryNetwork: "USB", BackupNetwork: "wan", ProxyEndpoints: []string{"198.51.100.10/32", "198.51.100.11/32"}})
	sn := &fakeSnapshotter{snap: snapUSB()}
	guard := &fakeGuard{res: GuardCheckResult{Present: true, Ifindex: 2}}
	cl := &fakeCleaner{res: CleanupResult{SocketCandidates: 1}}
	deps := Dependencies{Snapshotter: sn, Guard: guard, Cleaner: cl, ModeOverride: "active"}
	if _, err := NewCoordinator(cfg, deps); err == nil {
		t.Fatal("unexpected elevation to active")
	}
	deps.ModeOverride = ""
	coord, err := NewCoordinator(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.EstablishBaseline(t.Context()); err != nil {
		t.Fatal(err)
	}
	sn.set(snapWANAfterUSBUnplug())
	ev := coord.ProcessNow(t.Context(), 0, TransitionTrigger{})
	if ev == nil || ev.Confidence != ConfidenceDegraded || ev.CandidateCount != 1 || ev.ClosedCount != 0 || guard.enforceObserved[0] ||
		len(cl.calls) != 1 || !cl.calls[0].DryRun || len(cl.calls[0].OnlyDestinations) != 2 {
		t.Fatalf("observation failed %+v %#v", ev, cl.calls)
	}
}

func TestOnlyMatchingLocalSocketCanCorroborateConntrack(t *testing.T) {
	old := netip.MustParseAddr("192.168.11.2")
	ct := ParseConntrackEntries(`tcp 6 40 ESTABLISHED src=192.168.8.9 dst=198.51.100.10 sport=41000 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41000
tcp 6 40 ESTABLISHED src=192.168.11.2 dst=198.51.100.10 sport=41001 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41001
tcp 6 40 ESTABLISHED src=192.168.11.2 dst=198.51.100.10 sport=41000 dport=443 src=198.51.100.10 dst=192.168.11.2 sport=443 dport=41000`)
	rows := FilterConntrack(ct, CleanupRequest{OldSourceIP: old})
	sockets := ParseSSSockets(`ESTAB 0 0 192.168.11.2:41000 198.51.100.10:443 users:(("clash",pid=8204,fd=25))`, "tcp")
	if len(rows) != 2 || SocketConntrackMatches(rows, sockets) != 1 || SocketConntrackMatches(rows, nil) != 0 {
		t.Fatalf("unrelated flows entered the preview %+v", rows)
	}
}

func TestProbeRejectsConflictingTargetsAndReloadedPolicy(t *testing.T) {
	cfg := testRoutedConfig(t, nil)
	for _, raw := range []string{"http://198.51.100.10", "http://example.com", "https://[::1]", "http://127.0.0.1"} {
		if _, err := resolveProbeTargetIP(policy.HandoffProbeConfig{TargetURL: raw, TargetIP: "203.0.113.2"}); err == nil {
			t.Errorf("accepted ambiguous target %s", raw)
		}
	}
	h := policy.HandoffProbeConfig{TargetURL: "https://example.com:8443/ok", TargetIP: "203.0.113.2"}
	if err := VerifyProbeTargetForbidden(cfg, h); err != nil {
		t.Fatal(err)
	}
	tr, err := buildProbeTransport("http://127.0.0.1:7893", ProbeAuth{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	target, host := pinnedProbeURL(h, tr)
	if target != "https://203.0.113.2:8443/ok" || host != "example.com:8443" || tr.TLSClientConfig.ServerName != "example.com" || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("HTTPS target must use the checked IP with the original TLS identity")
	}
	if err := os.WriteFile(cfg.Policy, []byte(`{"schema":1,"networks":["203.0.113.0/24"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyProbeTargetForbidden(cfg, h); err == nil {
		t.Fatal("probe ignored a live policy update")
	}
	for _, raw := range []string{"transparent", "http://192.168.8.1:7893", "http://u:p@127.0.0.1:7893"} {
		if _, err := buildProbeTransport(raw, ProbeAuth{}, time.Second); err == nil {
			t.Fatalf("accepted unsafe proxy %q", raw)
		}
	}
}

func TestProbeHTTPProxyAuthenticationAndRedaction(t *testing.T) {
	const wantUser = "Clash"
	const wantPass = "s3cr3t:p@ss"
	wantHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != wantHeader {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	authFile := filepath.Join(t.TempDir(), "probe.auth")
	if err := os.WriteFile(authFile, []byte(wantUser+":"+wantPass+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode: policy.HandoffModeActive,
		ReadinessProbe: &policy.HandoffProbeConfig{
			ProxyURL:        srv.URL,
			ProxyAuthFile:   authFile,
			TargetURL:       "http://203.0.113.10/generate_204",
			TargetIP:        "203.0.113.10",
			TimeoutMS:       1000,
			MaxWindowMS:     2000,
			RetryIntervalMS: 50,
		},
	})
	res := (DefaultProber{}).Probe(t.Context(), cfg, time.Now())
	if !res.Succeeded || res.HTTPStatus != http.StatusNoContent || res.ProxyReadyMS == nil || res.Confidence != ConfidenceConfirmed {
		t.Fatalf("expected authenticated HTTP probe to succeed, got %+v", res)
	}

	// Wrong credentials must fail without leaking secrets in the error message.
	badProber := DefaultProber{
		LoadAuth: func(context.Context, policy.HandoffProbeConfig) (ProbeAuth, error) {
			return ProbeAuth{Username: wantUser, Password: "wrong-password-token"}, nil
		},
	}
	badRes := badProber.Probe(t.Context(), cfg, time.Now())
	if badRes.Succeeded || strings.Contains(badRes.Error, "wrong-password-token") || strings.Contains(badRes.Error, wantUser) {
		t.Fatalf("expected failed auth probe with sanitized error, got %+v", badRes)
	}

	// World-readable auth file must be rejected on POSIX hosts.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(authFile, 0644); err != nil {
			t.Fatal(err)
		}
		permRes := (DefaultProber{}).Probe(t.Context(), cfg, time.Now())
		if permRes.Attempted || permRes.ConfidenceReason != "probe_auth_error" {
			t.Fatalf("expected permissive auth file to fail closed, got %+v", permRes)
		}
	}
}

func TestProbeSOCKS5Authentication(t *testing.T) {
	const wantUser = "Clash"
	const wantPass = "tok3n"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				// Greeting: VER=5, NMETHODS, METHODS...
				ver, err := r.ReadByte()
				if err != nil || ver != 0x05 {
					return
				}
				nm, err := r.ReadByte()
				if err != nil {
					return
				}
				methods := make([]byte, nm)
				if _, err := io.ReadFull(r, methods); err != nil {
					return
				}
				// Require RFC 1929 username/password auth (method 0x02).
				_, _ = c.Write([]byte{0x05, 0x02})
				if aver, err := r.ReadByte(); err != nil || aver != 0x01 {
					return
				}
				ulen, err := r.ReadByte()
				if err != nil {
					return
				}
				ubuf := make([]byte, ulen)
				if _, err := io.ReadFull(r, ubuf); err != nil {
					return
				}
				plen, err := r.ReadByte()
				if err != nil {
					return
				}
				pbuf := make([]byte, plen)
				if _, err := io.ReadFull(r, pbuf); err != nil {
					return
				}
				if string(ubuf) != wantUser || string(pbuf) != wantPass {
					_, _ = c.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = c.Write([]byte{0x01, 0x00})
				// CONNECT request: VER, CMD, RSV, ATYP, ADDR, PORT
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(r, hdr); err != nil || hdr[1] != 0x01 {
					return
				}
				switch hdr[3] {
				case 0x01:
					_, _ = io.CopyN(io.Discard, r, 4+2)
				case 0x03:
					dlen, _ := r.ReadByte()
					_, _ = io.CopyN(io.Discard, r, int64(dlen)+2)
				default:
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				if _, err := http.ReadRequest(r); err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}(conn)
		}
	}()

	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode: policy.HandoffModeActive,
		ReadinessProbe: &policy.HandoffProbeConfig{
			ProxyURL:        "socks5://" + ln.Addr().String(),
			TargetURL:       "http://203.0.113.10/generate_204",
			TargetIP:        "203.0.113.10",
			TimeoutMS:       1000,
			MaxWindowMS:     2000,
			RetryIntervalMS: 50,
		},
	})
	prober := DefaultProber{
		LoadAuth: func(context.Context, policy.HandoffProbeConfig) (ProbeAuth, error) {
			return ProbeAuth{Username: wantUser, Password: wantPass}, nil
		},
	}
	res := prober.Probe(t.Context(), cfg, time.Now())
	if !res.Succeeded || res.HTTPStatus != http.StatusNoContent || res.Confidence != ConfidenceConfirmed {
		t.Fatalf("expected authenticated SOCKS5 probe to succeed, got %+v", res)
	}
}

func TestProbeRedirectIsNotReadiness(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://203.0.113.2/login", http.StatusFound)
	}))
	defer srv.Close()
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{Mode: "observe", ReadinessProbe: &policy.HandoffProbeConfig{ProxyURL: srv.URL, TargetURL: "http://203.0.113.1/", TimeoutMS: 300, MaxWindowMS: 500, RetryIntervalMS: 100}})
	res := (DefaultProber{}).Probe(t.Context(), cfg, time.Now())
	if res.Succeeded || res.ProxyReadyMS != nil || res.ProxyTCPMS != nil || res.LocalProxyTCPMS == nil || res.Confidence != ConfidenceTimeout {
		t.Fatalf("misleading readiness %+v", res)
	}
}

type blockingProber struct {
	started chan struct{}
}

func (p *blockingProber) Probe(ctx context.Context, _ policy.RoutedConfig, _ time.Time) ProbeResult {
	close(p.started)
	<-ctx.Done()
	return ProbeResult{Attempted: true, Confidence: ConfidenceUnobserved, ConfidenceReason: "probe_cancelled"}
}

func TestCancelledProbePreservesVerifiedAction(t *testing.T) {
	cfg := testRoutedConfig(t, &policy.UplinkHandoffConfig{
		Mode:              policy.HandoffModeActive,
		HandoverConfirmed: true,
		PrimaryNetwork:    "USB",
		BackupNetwork:     "wan",
		ProxyEndpoints:    []string{"198.51.100.10/32"},
		ReadinessProbe: &policy.HandoffProbeConfig{
			ProxyURL:  "http://127.0.0.1:7893",
			TargetURL: "http://203.0.113.10/",
		},
	})
	sn := &fakeSnapshotter{snap: snapUSB()}
	gd := &fakeGuard{res: GuardCheckResult{CommonOK: true, Protected: true, Present: true, Ifindex: 2}}
	bp := &blockingProber{started: make(chan struct{})}
	coord, err := NewCoordinator(cfg, Dependencies{Snapshotter: sn, Guard: gd, Prober: bp})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.EstablishBaseline(t.Context()); err != nil {
		t.Fatal(err)
	}
	sn.set(snapWANAfterUSBUnplug())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan *Event, 1)
	go func() {
		done <- coord.ProcessNow(ctx, 0, TransitionTrigger{Origin: OriginNetlinkLinkDown})
	}()
	<-bp.started
	cancel()
	ev := <-done
	if ev == nil || ev.Action != "failover_preview" || ev.GuardStatus != GuardStatusVerified ||
		ev.Confidence != ConfidenceUnobserved || !strings.Contains(ev.ConfidenceReason, "probe_cancelled") {
		t.Fatalf("cancelled probe should preserve verified action, got %+v", ev)
	}
}
