package maccli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

// Use an actual Unix socket and kernel peer credentials, without changing
// system files, invoking the installed CLI or requiring administrator access.
func roundTripReader(t *testing.T, action string, clientUID, serverUID uint32, get func(context.Context, string) ([]byte, error)) (reply, error) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "clatch-reader-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Name: filepath.Join(dir, "test.sock"), Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveQuery(peer, clientUID, get, nil)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	r, err := exchange(ctx, conn, serverUID, action)
	conn.Close()
	<-done
	return r, err
}

func TestReaderAccess(t *testing.T) {
	uid := uint32(os.Geteuid())
	for _, tc := range []struct {
		action               string
		clientUID, serverUID uint32
	}{
		{"status", uid + 1, uid}, {"show", uid, uid + 1},
		{"add", uid, uid}, {"remove", uid, uid}, {"pause", uid, uid}, {"resume", uid, uid},
		{"status\n", uid, uid}, {"show ", uid, uid}, {"show\x00", uid, uid}, {"show --config /tmp/file", uid, uid},
		{"blocks\n", uid, uid}, {"blocks --interface en0", uid, uid}, {"enable-pflog", uid, uid},
		{"health", uid, uid}, {"explain", uid, uid}, {"explain ::1", uid, uid},
		{"plan --config /tmp", uid, uid}, {"install apply", uid, uid}, {"plan", uid + 1, uid},
		{"explain 192.0.2.1", uid + 1, uid}, {"explain 192.0.2.1", uid, uid + 1},
		{"explain 192.0.2.1/32", uid, uid}, {"explain 192.0.2.1\n", uid, uid},
		{"explain 010.0.0.1", uid, uid}, {"explain 255.255.255.255x", uid, uid},
		{"explain --config /tmp/a", uid, uid}, {"explain host.example", uid, uid},
	} {
		calls := 0
		_, err := roundTripReader(t, tc.action, tc.clientUID, tc.serverUID, func(context.Context, string) ([]byte, error) {
			calls++
			return nil, nil
		})
		if err == nil || calls != 0 {
			t.Fatalf("accepted %+v: %d calls, err=%v", tc, calls, err)
		}
	}
}

func TestReaderPlanAndPendingTrial(t *testing.T) {
	uid := uint32(os.Geteuid())
	h := Host{query: func(_ context.Context, action string) (reply, error) {
		return roundTripReader(t, action, uid, uid, func(_ context.Context, verb string) ([]byte, error) {
			if verb == "plan" {
				return []byte(`{"mode":"macos","guard_mode":"pf-single-layer","anchor":"custom.guard","direct_networks":2,"tun_devices":[],"syntax_valid":true,"config":"/private/file","plan_sha256":"` + planDigest + `"}`), nil
			}
			return []byte(trialGuard), nil
		})
	}}
	status, err := h.Status(t.Context())
	if err != nil || status.State != "pending" || status.ExpiresAt != "2099-01-02T03:04:05Z" || bytes.Contains(encode(t, status), []byte("private")) {
		t.Fatalf("unexpected pending status: %+v, %v", status, err)
	}
	plan, err := h.query(t.Context(), "plan")
	if err != nil || plan.Plan == nil || plan.Plan.Digest != planDigest || bytes.Contains(encode(t, plan), []byte("private")) {
		t.Fatalf("unexpected plan: %+v, %v", plan, err)
	}
}

func TestReaderExplanation(t *testing.T) {
	uid := uint32(os.Geteuid())
	report := []byte(`{"mode":"macos","live":true,"live_matches_config":false,"config":"/private/config",
		"verdict":{"address":"203.0.113.9","decision":"allow_direct","matched_prefix":"203.0.113.0/24"},
		"live_verdict":{"address":"203.0.113.9","decision":"deny_egress","explanation":"private"}}`)
	h := Host{query: func(_ context.Context, action string) (reply, error) {
		r, err := roundTripReader(t, action, uid, uid, func(_ context.Context, verb string) ([]byte, error) {
			if verb != action {
				t.Errorf("unexpected query %q", verb)
			}
			return report, nil
		})
		if bytes.Contains(encode(t, r), []byte("private")) {
			t.Fatal("forwarded private report")
		}
		return r, err
	}}
	want := client.Explanation{Address: "203.0.113.9", Decision: "deny_egress", Live: true, Mismatch: true}
	if got, err := h.Explain(t.Context(), netip.MustParseAddr(want.Address)); err != nil || got != want {
		t.Fatalf("projected explanation: %+v, %v", got, err)
	}
	if _, err := h.Explain(t.Context(), netip.MustParseAddr("203.0.113.8")); !errors.Is(err, client.ErrReaderQuery) {
		t.Fatalf("accepted different address: %v", err)
	}
}

func TestReaderFallbackBeforeInstallOnly(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "clatch-upgrade-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	job := filepath.Join(dir, "job.plist")
	socket, old := filepath.Join(dir, "new"), filepath.Join(dir, "old")
	listen := func(path string) {
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
	}
	check := func(allowLegacy bool, want string) {
		t.Helper()
		conn, err := connectReader(t.Context(), allowLegacy, socket, job, old)
		if err != nil {
			if want != "" {
				t.Fatalf("wanted %s, got %v", want, err)
			}
			return
		}
		defer conn.Close()
		if got := conn.RemoteAddr().String(); got != want {
			t.Fatalf("connected to %s, want %s", got, want)
		}
	}
	listen(old)
	check(true, old)
	check(false, "")
	if err := os.Symlink("missing.sock", socket); err != nil {
		t.Fatal(err)
	}
	check(true, "")
	if err := os.Remove(socket); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(job, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(true, "")
	listen(socket)
	check(false, socket)
	check(true, socket)
}

func TestReaderStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "reader-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "reader.sock")
	if socketStale(t.Context(), path) {
		t.Fatal("missing path reported stale")
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	live := !socketStale(t.Context(), path)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if !live || !socketStale(t.Context(), path) || ReaderSocketStale(t.Context(), path) {
		t.Fatal("only a fixed, unbound reader socket may be retired")
	}
}

func TestReaderProjection(t *testing.T) {
	uid := uint32(os.Geteuid())
	status := []byte(`{"state":"paused","summary":"private reason","details":{"pause":{"expires_at":"2026-12-11T02:00:00Z","reason":"private reason"},"pending":{"token":"private token"}}}`)
	list := []byte(`{"action":"show","networks":["192.0.2.0/24","198.51.100.0/24"],"applied":false,"sources":{"geoip_codes":["CN"],"custom_networks":["198.51.100.0/24"]}}`)
	h := Host{query: func(_ context.Context, action string) (reply, error) {
		return roundTripReader(t, action, uid, uid, func(_ context.Context, verb string) ([]byte, error) {
			if verb == "status" {
				return status, nil
			}
			return list, nil
		})
	}}
	s, err := h.Status(t.Context())
	if err != nil || !s.CanResume || s.ExpiresAt == "" {
		t.Fatalf("status=%+v err=%v", s, err)
	}
	w, err := h.List(t.Context())
	if err != nil || !slices.Equal(w.Networks, []string{"198.51.100.0/24"}) || !slices.Equal(w.GeoIPCodes, []string{"CN"}) {
		t.Fatalf("list=%+v err=%v", w, err)
	}
	data, err := json.Marshal(reply{Status: &s, List: &w})
	if err != nil || bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("192.0.2.0")) {
		t.Fatalf("unexpected data in reply: %s", data)
	}
	_, err = roundTripReader(t, "show", uid, uid, func(context.Context, string) ([]byte, error) {
		return nil, errors.New("private file path")
	})
	if !errors.Is(err, client.ErrReaderQuery) {
		t.Fatalf("query failure: %v", err)
	}
}
