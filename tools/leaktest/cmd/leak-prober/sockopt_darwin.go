//go:build darwin

package main

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// bindControl returns a net.Dialer / net.ListenConfig Control function that binds
// the socket directly to ifaceName via macOS IP_BOUND_IF / IPV6_BOUND_IF so traffic
// attempts to bypass the system routing table (and any TUN default route).
func bindControl(ifaceName string, reusePort bool) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		iface, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return fmt.Errorf("lookup interface %s: %w", ifaceName, err)
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if reusePort {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}
			switch network {
			case "tcp6", "udp6", "ip6:ipv6-icmp":
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
			default:
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}

// sendBoundICMP sends an unprivileged DGRAM ICMP Echo Request bound directly to
// ifaceName via IP_BOUND_IF on macOS.
func sendBoundICMP(_ context.Context, ifaceName, targetIP string, wire []byte, timeout time.Duration) (bool, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return false, fmt.Errorf("lookup interface %s: %w", ifaceName, err)
	}
	ip := net.ParseIP(targetIP).To4()
	if ip == nil {
		return false, fmt.Errorf("invalid IPv4 target %q", targetIP)
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)

	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index); err != nil {
		return false, err
	}
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)

	var sa unix.SockaddrInet4
	copy(sa.Addr[:], ip)
	if err := unix.Sendto(fd, wire, 0, &sa); err != nil {
		return false, err
	}
	buf := make([]byte, 1500)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
