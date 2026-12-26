package maccli

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type uplink struct {
	device          string
	index           int
	source, gateway netip.Addr
}

// Only an unscoped IPv4 default through a physical enN device qualifies.
// Skip scoped backups, tunnel split routes, cloned hosts and ambiguous paths.
func defaultGateway(messages []route.Message) (int, netip.Addr) {
	var index int
	var gateway netip.Addr
	for _, msg := range messages {
		r, ok := msg.(*route.RouteMessage)
		// This is a table dump, not a reply to an individual request.
		// On Darwin x/net decodes the route's use counter as Message.Err.
		if !ok || len(r.Addrs) <= unix.RTAX_NETMASK ||
			r.Flags&(unix.RTF_IFSCOPE|unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 ||
			r.Flags&(unix.RTF_UP|unix.RTF_GATEWAY) != unix.RTF_UP|unix.RTF_GATEWAY {
			continue
		}
		dst, ok := r.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok || dst.IP != [4]byte{} {
			continue
		}
		if m := r.Addrs[unix.RTAX_NETMASK]; m != nil {
			if mask, ok := m.(*route.Inet4Addr); !ok || mask.IP != [4]byte{} {
				continue
			}
		}
		gw, ok := r.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr)
		if !ok || index != 0 {
			return 0, netip.Addr{}
		}
		index, gateway = r.Index, netip.AddrFrom4(gw.IP)
	}
	return index, gateway
}

func currentUplink() uplink {
	b, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return uplink{}
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return uplink{}
	}
	idx, gateway := defaultGateway(messages)
	if idx == 0 || !gateway.IsGlobalUnicast() {
		return uplink{}
	}
	dev, err := net.InterfaceByIndex(idx)
	if err != nil || !strings.HasPrefix(dev.Name, "en") || dev.Flags&(net.FlagUp|net.FlagRunning) != net.FlagUp|net.FlagRunning {
		return uplink{}
	}
	if _, err := strconv.ParseUint(dev.Name[2:], 10, 32); err != nil {
		return uplink{}
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return uplink{}
	}
	var source netip.Addr
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err == nil && p.Addr().IsGlobalUnicast() && p.Contains(gateway) {
			if source.IsValid() {
				return uplink{}
			}
			source = p.Addr()
		}
	}
	if !source.IsValid() {
		return uplink{}
	}
	return uplink{dev.Name, idx, source, gateway}
}

// A routing message is only a wakeup. Never act on its payload. Avoid
// per-destination cache churn and RTM_GET feedback from other route probes.
func routeWake(b []byte) bool {
	if len(b) < 4 || b[2] != unix.RTM_VERSION {
		return false
	}
	switch b[3] {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO, unix.RTM_IFINFO2:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
		if err != nil {
			return true
		}
		for _, msg := range msgs {
			if r, ok := msg.(*route.RouteMessage); ok && r.Flags&(unix.RTF_HOST|unix.RTF_LLINFO|unix.RTF_WASCLONED) == 0 {
				return true
			}
		}
	}
	return false
}

func routeEvents(ctx context.Context) <-chan struct{} {
	wake := make(chan struct{}, 1)
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		close(wake)
		return wake
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		close(wake)
		return wake
	}
	f := os.NewFile(uintptr(fd), "route")
	go func() {
		defer close(wake)
		defer f.Close()
		stop := context.AfterFunc(ctx, func() { f.Close() })
		defer stop()
		var buf [8192]byte
		for ctx.Err() == nil {
			n, err := f.Read(buf[:])
			if err != nil {
				return
			}
			if routeWake(buf[:n]) {
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}
	}()
	return wake
}
