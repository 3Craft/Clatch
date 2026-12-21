//go:build linux

package main

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func bindControl(ifaceName string, reusePort bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if reusePort {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func sendBoundICMP(ctx context.Context, ifaceName, targetIP string, wire []byte, timeout time.Duration) (bool, error) {
	lc := net.ListenConfig{Control: bindControl(ifaceName, false)}
	pc, err := lc.ListenPacket(ctx, "ip4:icmp", "0.0.0.0")
	if err != nil {
		return false, err
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(timeout))
	if _, err := pc.WriteTo(wire, &net.IPAddr{IP: net.ParseIP(targetIP)}); err != nil {
		return false, err
	}
	buf := make([]byte, 1500)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
