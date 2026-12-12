package macreader

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

// Run only inside the host-only Mac lab with an active, logging Clatch
// guard. The test peer must be on its private LAN, covered by deny_lan_dns.
func TestIsolatedBlockLog(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("CLATCH_TEST_MACOS_LIVE") != "isolated-vm" {
		t.Skip("requires isolated macOS guest")
	}
	target, err := netip.ParseAddrPort(os.Getenv("CLATCH_TEST_LOG_PEER"))
	if err != nil || !target.Addr().Is4() || !target.Addr().IsPrivate() || target.Port() != 853 {
		t.Fatal("expected private IPv4 lab peer on port 853")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	socket, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	local := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	sent := false
	var tcp, udp bool
	done := errors.New("matched")
	err = streamBlocks(ctx, os.Getenv("CLATCH_TEST_LOG_CONFIG"), func(batch client.BlockBatch) error {
		if !sent {
			sent = true
			_, _ = socket.Write([]byte("Clatch log test"))
			go func() {
				d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(local)}
				if conn, err := d.DialContext(ctx, "tcp4", target.String()); err == nil {
					conn.Close()
				}
			}()
		}
		for _, b := range batch.Entries {
			if b.Source == local && b.Target == target {
				t.Logf("matched %+v", b)
				if b.Rule != "deny_lan_dns" || b.PID != 0 && b.PID != os.Getpid() {
					t.Fatal("incorrect attribution")
				}
				udp = udp || b.Protocol == "UDP" && b.PID == os.Getpid() && b.Process != ""
				tcp = tcp || b.Protocol == "TCP"
			}
			if tcp && udp {
				return done
			}
		}
		return nil
	})
	if !errors.Is(err, done) {
		t.Fatalf("reading block log: %v, sent=%v", err, sent)
	}
}
