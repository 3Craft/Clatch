package health

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func BenchmarkDNS_LocalUDP(b *testing.B) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer pc.Close()
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(2 << 20)
		_ = uc.SetWriteBuffer(2 << 20)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(buf[:n]); err != nil || len(msg.Questions) == 0 {
				continue
			}
			q := msg.Questions[0]
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: msg.Header.ID, Response: true, RCode: dnsmessage.RCodeSuccess},
				Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 10}},
				}},
			}
			if raw, err := resp.Pack(); err == nil {
				_, _ = pc.WriteTo(raw, addr)
			}
		}
	}()
	addrPort := netip.MustParseAddrPort(pc.LocalAddr().String())
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if n, err := DNS(context.Background(), addrPort, "udp4", "example.com", dnsmessage.TypeA, false); err != nil || n != 1 {
			b.Fatalf("n=%d err=%v", n, err)
		}
	}
}
