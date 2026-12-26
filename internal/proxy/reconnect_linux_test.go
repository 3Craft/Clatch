package proxy

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Uses only sockets created by this test. Exercises the same PID-safe duplicate
// and TCP tuple extraction as the daemon on OpenWrt.
func TestReconnectPinnedSocket(t *testing.T) {
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	peer, e := l.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	p, e := unix.PidfdOpen(unix.Getpid(), 0)
	if e != nil {
		t.Skipf("pidfd_open unavailable: %v", e)
	}
	defer unix.Close(p)
	raw, e := c.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var copyFD int
	var getErr error
	if e := raw.Control(func(fd uintptr) { copyFD, getErr = unix.PidfdGetfd(p, int(fd), 0) }); e != nil {
		t.Fatal(e)
	}
	if getErr != nil {
		t.Skipf("kernel/sandbox does not allow pidfd_getfd: %v", getErr)
	}
	defer unix.Close(copyFD)
	src, dst, ok := tcpPair(t.Context(), copyFD)
	if !ok || !src.IsLoopback() || dst != l.Addr().(*net.TCPAddr).AddrPort() {
		t.Fatal("unexpected TCP pair", src, dst)
	}
	if e := unix.Shutdown(copyFD, unix.SHUT_RDWR); e != nil {
		t.Fatal(e)
	}
	if _, _, ok := tcpPair(t.Context(), copyFD); ok {
		t.Fatal("retired socket counted as established")
	}
}

func TestReconnectOneShotCannotApply(t *testing.T) {
	if (ReconnectConfig{}).Reconnect(context.Background(), true, true, nil) == nil {
		t.Fatal("accepted --apply --once")
	}
}

func TestSynSentPeerRequiresPinnedSocket(t *testing.T) {
	local := &unix.SockaddrInet4{Addr: [4]byte{192, 0, 2, 10}, Port: 50000}
	// Linux prints the two IPv4 addresses in native byte order on our LE targets.
	const row = "  1: 0A0200C0:C350 017100CB:01BB 02 00000001:00000000 01:00000000 00000000 0 0 12345 2"
	want := netip.MustParseAddrPort("203.0.113.1:443")
	if got, ok := synSentPeer(t.Context(), strings.NewReader("header\n"+row), 12345, local); !ok || got != want {
		t.Fatalf("got %v, %v", got, ok)
	}
	for _, bad := range []string{
		strings.Replace(row, "12345", "12346", 1),
		strings.Replace(row, "C350", "C351", 1),
		strings.Replace(row, "0A0200C0", "0B0200C0", 1),
		strings.Replace(row, " 02 ", " 01 ", 1),
		strings.Replace(row, "01BB", "xxxx", 1),
		row[:32],
	} {
		if _, ok := synSentPeer(t.Context(), strings.NewReader(bad), 12345, local); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok := synSentPeer(ctx, strings.NewReader(row), 12345, local); ok {
		t.Fatal("lookup ignored cancellation")
	}
}
