package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A UDP connect performs a kernel route lookup without sending a datagram.
// Only unmarked IPv4 uplinks with matching TCP/UDP policy are supported.
func routeSource(dst netip.AddrPort) netip.Addr {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// Only a successful lookup can establish absence. In particular, a transient
// interface query failure must not shorten the failback drain.
func onDevice(devices []net.Interface, name string, ip netip.Addr) (uplink, error) {
	for _, nic := range devices {
		if nic.Name != name || nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagRunning == 0 {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			return uplink{}, err
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == ip {
				return uplink{name, nic.Index, ip}, nil
			}
		}
	}
	return uplink{}, nil
}

func uplinkGone(old uplink) bool {
	devices, err := net.Interfaces()
	if err != nil {
		return false
	}
	current, err := onDevice(devices, old.device, old.ip)
	return err == nil && current != old
}

func (c ReconnectConfig) route() uplink {
	return c.routeTo(c.Endpoints[0])
}

func (c ReconnectConfig) routeTo(peer netip.AddrPort) uplink {
	src := routeSource(peer)
	if !src.Is4() {
		return uplink{}
	}
	devices, err := net.Interfaces()
	if err != nil {
		return uplink{}
	}
	a, aErr := onDevice(devices, c.Primary, src)
	b, bErr := onDevice(devices, c.Backup, src)
	if aErr != nil || bErr != nil || (a.device == "") == (b.device == "") {
		return uplink{}
	}
	if a.device != "" {
		return a
	}
	return b
}

// Pin the exact process before touching its sockets. PID reuse, an executable
// replacement, multiple matching cores or an inaccessible pidfd fail closed.
func openCore(path string) (int, string, error) {
	exe, err := os.Stat(path)
	if err != nil || !exe.Mode().IsRegular() || exe.Mode().Perm()&0022 != 0 || exe.Sys().(*syscall.Stat_t).Uid != 0 {
		return -1, "", errors.New("expected a root-owned, non-writable-by-others core")
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return -1, "", errors.New("procfs unavailable")
	}
	found := -1
	var dir string
	for _, entry := range entries {
		pid, e := strconv.Atoi(entry.Name())
		if e != nil || pid <= 1 {
			continue
		}
		p := filepath.Join("/proc", entry.Name())
		if target, e := os.Readlink(p + "/exe"); e != nil || target != path {
			continue
		}
		if found >= 0 {
			unix.Close(found)
			return -1, "", errors.New("ambiguous core process")
		}
		found, err = unix.PidfdOpen(pid, 0)
		if err != nil {
			return -1, "", errors.New("pidfd_open unavailable")
		}
		current, e := os.Stat(p + "/exe")
		if e != nil || !os.SameFile(exe, current) {
			unix.Close(found)
			return -1, "", errors.New("core changed during inspection")
		}
		dir = p + "/fd"
	}
	if found < 0 {
		return -1, "", errors.New("no matching core")
	}
	return found, dir, nil
}

// Linux getpeername returns ENOTCONN during SYN_SENT. Only accept a
// /proc/net/tcp row for the pinned socket's inode, local address and port.
// A missing row or a state change during the lookup leaves the socket alone.
func synSentPeer(ctx context.Context, r io.Reader, inode uint64, local *unix.SockaddrInet4) (netip.AddrPort, bool) {
	wantInode := strconv.FormatUint(inode, 10)
	wantLocal := fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(local.Addr[:]), local.Port)
	rows := bufio.NewScanner(r)
	for ctx.Err() == nil && rows.Scan() {
		f := strings.Fields(rows.Text())
		if len(f) < 10 || f[3] != "02" || f[9] != wantInode || f[1] != wantLocal {
			continue
		}
		host, port, ok := strings.Cut(f[2], ":")
		ip, ipErr := strconv.ParseUint(host, 16, 32)
		n, portErr := strconv.ParseUint(port, 16, 16)
		if !ok || len(host) != 8 || len(port) != 4 || ipErr != nil || portErr != nil || n == 0 {
			break
		}
		var addr [4]byte
		binary.NativeEndian.PutUint32(addr[:], uint32(ip))
		return netip.AddrPortFrom(netip.AddrFrom4(addr), uint16(n)), true
	}
	return netip.AddrPort{}, false
}

func tcpPair(ctx context.Context, fd int) (netip.Addr, netip.AddrPort, bool) {
	local, _ := unix.Getsockname(fd)
	src, ok := local.(*unix.SockaddrInet4)
	if !ok {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	proto, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if err != nil || proto != unix.IPPROTO_TCP {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	switch info.State {
	case unix.BPF_TCP_ESTABLISHED:
		remote, _ := unix.Getpeername(fd)
		if dst, ok := remote.(*unix.SockaddrInet4); ok {
			peer := netip.AddrPortFrom(netip.AddrFrom4(dst.Addr), uint16(dst.Port))
			return netip.AddrFrom4(src.Addr), peer, true
		}
	case unix.BPF_TCP_SYN_SENT:
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Ino == 0 {
			break
		}
		f, err := os.Open("/proc/net/tcp")
		if err != nil {
			break
		}
		defer f.Close()
		peer, found := synSentPeer(ctx, f, uint64(st.Ino), src)
		after, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if found && err == nil && after.State == unix.BPF_TCP_SYN_SENT {
			return netip.AddrFrom4(src.Addr), peer, true
		}
	}
	return netip.Addr{}, netip.AddrPort{}, false
}

func (c ReconnectConfig) inspect(ctx context.Context, move transition, ev *ReconnectEvent) error {
	pidfd, dir, e := openCore(c.Executable)
	if e != nil {
		return e
	}
	defer unix.Close(pidfd)
	entries, e := os.ReadDir(dir)
	if e != nil {
		return errors.New("core file descriptors unavailable")
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		link, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil || !strings.HasPrefix(link, "socket:[") {
			continue
		}
		n, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		// Work only on a duplicate pinned to this socket. Never act by fd number,
		// connection ID or a tuple obtained before a possible close/reuse.
		fd, err := unix.PidfdGetfd(pidfd, n, 0)
		if err == unix.EBADF {
			continue
		}
		if err != nil {
			return fmt.Errorf("pidfd_getfd: %w", err)
		}
		src, peer, ok := tcpPair(ctx, fd)
		if ok && c.matches(move.from.ip, src, peer) {
			ev.Matched++
			if ev.Apply {
				bound, berr := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
				mark, merr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK)
				// A route can reverse during a long scan, even for the same peer.
				if berr != nil || bound != "" || merr != nil || mark != 0 ||
					c.routeTo(peer) != move.to || ctx.Err() != nil {
					ev.Skipped++
				} else if err := unix.Shutdown(fd, unix.SHUT_RDWR); err != nil {
					ev.Skipped++
				} else {
					ev.Shutdown++
				}
			}
		}
		unix.Close(fd)
	}
	return nil
}

func watchRouteChanges(ctx context.Context, wake chan<- struct{}) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV4_RULE,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return err
	}
	tv := unix.Timeval{Sec: 0, Usec: 250000}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n <= 0 {
			continue
		}
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// Reconnect samples actual upstream routing, independent of the route manager.
// It never modifies routes, filters, proxy configuration or conntrack.
func (c ReconnectConfig) Reconnect(ctx context.Context, apply, once bool, emit func(ReconnectEvent) error) error {
	if apply && once {
		return errors.New("one-shot inspection cannot apply changes")
	}
	var state tracker
	var verify *transition
	var verifyAt time.Time

	wake := make(chan struct{}, 1)
	if !once {
		watchCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		// Polling remains active if the netlink socket is unavailable.
		go watchRouteChanges(watchCtx, wake)
	}

	// Poll every 40ms alongside NETLINK_ROUTE so silent kernel route managers
	// (e.g. kmwan soft failover without netlink multicast) are still caught fast.
	pollInterval := 40 * time.Millisecond
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	deadlineTimer := time.NewTimer(time.Hour)
	defer deadlineTimer.Stop()

	baseline := true
	for {
		now := time.Now()
		current := c.route()
		oldGone := false
		if state.drain != nil {
			oldGone = uplinkGone(state.drain.from)
		} else if state.active.ip.IsValid() && current != state.active {
			oldGone = uplinkGone(state.active)
		}
		move, changed := state.update(now, current, oldGone, c)
		if baseline && (current.ip.IsValid() || once) {
			if !current.ip.IsValid() {
				return errors.New("no unambiguous proxy route via either configured device")
			}
			ev := ReconnectEvent{Event: "baseline", To: current.device, Apply: apply}
			// Count active connections on the current path. Startup never closes anything.
			check := ReconnectEvent{}
			err := c.inspect(ctx, transition{from: current}, &check)
			ev.Matched = check.Matched
			if err != nil {
				if once {
					return err
				}
				ev.Problem = err.Error()
			}
			if err := emit(ev); err != nil {
				return err
			}
			if once {
				return nil
			}
			baseline = false
		}
		if verify != nil && !now.Before(verifyAt) {
			// One read-back after retirement. Never retry shutdown on an uncertain path.
			if current == verify.to {
				report := ReconnectEvent{Event: "verify", Apply: apply, From: verify.from.device, To: verify.to.device}
				check := ReconnectEvent{}
				if err := c.inspect(ctx, *verify, &check); err != nil {
					report.Problem = err.Error()
				} else {
					report.Remaining = &check.Matched
				}
				report.ElapsedMS = time.Since(verify.seen).Milliseconds()
				if err := emit(report); err != nil {
					return err
				}
			}
			verify = nil
		}
		if changed {
			ev := ReconnectEvent{Event: "route_change", Apply: apply, From: move.from.device, To: move.to.device}
			if err := c.inspect(ctx, move, &ev); err != nil {
				ev.Problem = err.Error()
			}
			if apply {
				m := move
				verify = &m
				verifyAt = time.Now().Add(50 * time.Millisecond)
			}
			ev.ElapsedMS = time.Since(move.seen).Milliseconds()
			if err := emit(ev); err != nil {
				return err
			}
		}

		// Arm a precise deadline timer when waiting on debounce, failback drain, or verify.
		var nextWake time.Duration
		hasDeadline := false
		if d, ok := state.nextWait(time.Now(), oldGone, c); ok {
			nextWake = d
			hasDeadline = true
		}
		if verify != nil {
			rem := time.Until(verifyAt)
			if rem < time.Millisecond {
				rem = time.Millisecond
			}
			if !hasDeadline || rem < nextWake {
				nextWake = rem
				hasDeadline = true
			}
		}
		var timerCh <-chan time.Time
		if hasDeadline {
			deadlineTimer.Reset(nextWake)
			timerCh = deadlineTimer.C
		}

		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-timerCh:
		case <-tick.C:
		}
	}
}
