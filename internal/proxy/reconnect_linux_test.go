package proxy

import (
	"context"
	"net"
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
	src, dst, ok := tcpPair(copyFD)
	if !ok || !src.IsLoopback() || dst != l.Addr().(*net.TCPAddr).AddrPort() {
		t.Fatal("unexpected TCP pair", src, dst)
	}
	if e := unix.Shutdown(copyFD, unix.SHUT_RDWR); e != nil {
		t.Fatal(e)
	}
	if _, _, ok := tcpPair(copyFD); ok {
		t.Fatal("retired socket counted as established")
	}
}

func TestReconnectOneShotCannotApply(t *testing.T) {
	if (ReconnectConfig{}).Reconnect(context.Background(), true, true, nil) == nil {
		t.Fatal("accepted --apply --once")
	}
}
