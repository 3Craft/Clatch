package proxy

import (
	"context"
	"errors"
	"fmt"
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

func onDevice(name string, ip netip.Addr) uplink {
	nic, err := net.InterfaceByName(name)
	if err != nil || nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagRunning == 0 {
		return uplink{}
	}
	addrs, err := nic.Addrs()
	if err != nil {
		return uplink{}
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == ip {
			return uplink{name, nic.Index, ip}
		}
	}
	return uplink{}
}

func (c ReconnectConfig) route() uplink {
	src := routeSource(c.Endpoints[0])
	if !src.Is4() {
		return uplink{}
	}
	a, b := onDevice(c.Primary, src), onDevice(c.Backup, src)
	if (a.device == "") == (b.device == "") {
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

func tcpPair(fd int) (netip.Addr, netip.AddrPort, bool) {
	proto, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
	if e != nil || proto != unix.IPPROTO_TCP {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil || info.State != unix.BPF_TCP_ESTABLISHED {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	local, _ := unix.Getsockname(fd)
	remote, _ := unix.Getpeername(fd)
	src, sok := local.(*unix.SockaddrInet4)
	dst, dok := remote.(*unix.SockaddrInet4)
	if !sok || !dok {
		return netip.Addr{}, netip.AddrPort{}, false
	}
	return netip.AddrFrom4(src.Addr), netip.AddrPortFrom(netip.AddrFrom4(dst.Addr), uint16(dst.Port)), true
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
		src, peer, ok := tcpPair(fd)
		if ok && c.matches(move.from.ip, src, peer) {
			ev.Matched++
			if ev.Apply {
				bound, berr := unix.GetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
				mark, merr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK)
				if berr != nil || bound != "" || merr != nil || mark != 0 ||
					onDevice(move.to.device, move.to.ip) != move.to || routeSource(peer) != move.to.ip ||
					ctx.Err() != nil {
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

// Reconnect samples actual upstream routing, independent of the route manager.
// It never modifies routes, filters, proxy configuration or conntrack.
func (c ReconnectConfig) Reconnect(ctx context.Context, apply, once bool, emit func(ReconnectEvent) error) error {
	if apply && once {
		return errors.New("one-shot inspection cannot apply changes")
	}
	var state tracker
	var verify *transition
	tick := time.NewTicker(110 * time.Millisecond)
	defer tick.Stop()
	baseline := true
	for {
		current := c.route()
		move, changed := state.update(time.Now(), current, c)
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
		if verify != nil {
			// One read-back on the next tick. Never retry shutdown on an uncertain path.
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
				verify = &move
			}
			ev.ElapsedMS = time.Since(move.seen).Milliseconds()
			if err := emit(ev); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
