//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"clatch-gateway/tools/leaktest/pkg/protocol"
)

// startRawSniffer opens an AF_PACKET raw socket bound to ifaceName (e.g. eth0)
// and delivers inbound packets destined for localAddrs into onEvent.
func startRawSniffer(ctx context.Context, ifaceName string, localAddrs map[netip.Addr]struct{}, onEvent func(protocol.CatcherEvent)) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}

	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		return fmt.Errorf("open AF_PACKET socket (requires root/CAP_NET_RAW): %w", err)
	}

	// Set a short receive timeout so context cancellation wakes cleanly.
	tv := unix.NsecToTimeval((250 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("set SO_RCVTIMEO: %w", err)
	}

	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  iface.Index,
	}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("bind AF_PACKET to %s: %w", ifaceName, err)
	}

	go func() {
		defer unix.Close(fd)
		buf := make([]byte, 65536)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			n, from, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
					continue
				}
				return
			}
			// Only inspect inbound packets (skip PACKET_OUTGOING).
			if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
				continue
			}

			pkt, ok := ParseEthernetFrame(buf[:n])
			if !ok {
				continue
			}
			if len(localAddrs) > 0 {
				if _, mine := localAddrs[pkt.DstIP.Unmap()]; !mine {
					continue
				}
			}
			if pkt.SrcIP.IsLoopback() {
				continue
			}

			ev := protocol.CatcherEvent{
				ServerTime:   time.Now().UTC(),
				Source:       "af_packet",
				Proto:        pkt.Proto,
				SrcIP:        pkt.SrcIP.String(),
				SrcPort:      pkt.SrcPort,
				DstIP:        pkt.DstIP.String(),
				DstPort:      pkt.DstPort,
				TCPFlags:     pkt.TCPFlags,
				PayloadBytes: len(pkt.Payload),
			}
			if tok, found := protocol.ExtractProbeToken(pkt.Payload); found {
				ev.Token = &tok
			}
			onEvent(ev)
		}
	}()

	return nil
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}
