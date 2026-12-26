//go:build linux

package handoff

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// WatchNetlink subscribes to Linux NETLINK_ROUTE link, IPv4 address, and IPv4 route groups
// and pushes TransitionTriggers onto out until ctx is cancelled.
func WatchNetlink(ctx context.Context, out chan<- TransitionTrigger) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open netlink route socket: %w", err)
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV4_RULE,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return fmt.Errorf("bind netlink route socket: %w", err)
	}

	tv := unix.Timeval{Sec: 0, Usec: 250000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	buf := make([]byte, 64*1024)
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
			return fmt.Errorf("read netlink route event: %w", err)
		}
		if n <= 0 {
			continue
		}
		now := time.Now()
		trig, relevant := classifyNetlinkPayload(buf[:n], now)
		if !relevant {
			continue
		}
		select {
		case out <- trig:
		default:
			// Channel full: coordinator will observe latest kernel state on next wakeup.
		}
	}
}

func classifyNetlinkPayload(raw []byte, observedAt time.Time) (TransitionTrigger, bool) {
	offset := 0
	var (
		hasLinkDown bool
		hasLinkUp   bool
		hasRoute    bool
		hasAddr     bool
	)
	for offset+unix.NLMSG_HDRLEN <= len(raw) {
		hdr := (*unix.NlMsghdr)(unsafe.Pointer(&raw[offset]))
		msgLen := int(hdr.Len)
		if msgLen < unix.NLMSG_HDRLEN || offset+msgLen > len(raw) {
			break
		}
		switch hdr.Type {
		case unix.RTM_DELLINK:
			hasLinkDown = true
		case unix.RTM_NEWLINK:
			if offset+unix.NLMSG_HDRLEN+unix.SizeofIfInfomsg <= len(raw) {
				ifi := (*unix.IfInfomsg)(unsafe.Pointer(&raw[offset+unix.NLMSG_HDRLEN]))
				if ifi.Flags&unix.IFF_RUNNING == 0 || ifi.Flags&unix.IFF_UP == 0 {
					hasLinkDown = true
				} else {
					hasLinkUp = true
				}
			} else {
				hasLinkUp = true
			}
		case unix.RTM_NEWROUTE, unix.RTM_DELROUTE, unix.RTM_NEWRULE, unix.RTM_DELRULE:
			hasRoute = true
		case unix.RTM_NEWADDR, unix.RTM_DELADDR:
			hasAddr = true
		}
		aligned := (msgLen + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
		if aligned <= 0 {
			break
		}
		offset += aligned
	}
	switch {
	case hasLinkDown:
		return TransitionTrigger{Origin: OriginNetlinkLinkDown, Reason: "link_down_or_removed", ObservedAt: observedAt}, true
	case hasRoute:
		return TransitionTrigger{Origin: OriginNetlinkRoute, Reason: "route_table_changed", ObservedAt: observedAt}, true
	case hasAddr:
		return TransitionTrigger{Origin: OriginNetlinkRoute, Reason: "interface_address_changed", ObservedAt: observedAt}, true
	case hasLinkUp:
		return TransitionTrigger{Origin: OriginNetlinkRoute, Reason: "link_up_or_updated", ObservedAt: observedAt}, true
	default:
		return TransitionTrigger{}, false
	}
}
