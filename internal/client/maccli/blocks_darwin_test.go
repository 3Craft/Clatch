package maccli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

func TestReaderLogStream(t *testing.T) {
	uid := uint32(os.Geteuid())
	block := client.Block{At: time.Now(), Source: netip.MustParseAddrPort("192.0.2.1:8888"), Target: netip.MustParseAddrPort("[2001:db8::8]:443"), Protocol: "TCP", Interface: "en0", Rule: "deny_ipv6", PID: 2, Process: "Sample"}
	for _, tc := range []struct {
		name      string
		serverUID uint32
		err, want error
	}{
		{"disconnect", uid, errors.New("private diagnostics"), client.ErrLogCapture},
		{"disabled", uid, client.ErrLogDisabled, client.ErrLogDisabled},
		{"no interface", uid, client.ErrLogInterface, client.ErrLogInterface},
		{"inactive", uid, client.ErrLogInactive, client.ErrLogInactive},
		{"unauthorized", uid + 1, nil, client.ErrLogReader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "log-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(dir)
			addr := &net.UnixAddr{Name: filepath.Join(dir, "test.sock"), Net: "unix"}
			ln, err := net.ListenUnix("unix", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			conn, err := net.DialUnix("unix", nil, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			peer, err := ln.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveQuery(peer, tc.serverUID, nil, func(c *net.UnixConn) {
					serveBlocks(c, func(ctx context.Context, emit func(client.BlockBatch) error) error {
						if tc.err == nil {
							t.Error("unauthorized stream")
						}
						for _, b := range []client.BlockBatch{{}, {}, {Entries: []client.Block{block}, Dropped: 3}} {
							if err := emit(b); err != nil {
								return err
							}
						}
						return tc.err
					})
				})
			}()
			var got []client.BlockBatch
			err = readBlocks(t.Context(), conn, uid, func(b client.BlockBatch) error { got = append(got, b); return nil })
			<-done
			if tc.serverUID != uid {
				if len(got) != 0 || err == nil {
					t.Fatal("accepted unauthorized client")
				}
				return
			}
			if !errors.Is(err, tc.want) || len(got) != 2 || len(got[1].Entries) != 1 || got[1].Dropped != 3 || got[1].Entries[0].Target != block.Target {
				t.Fatal(got, err)
			}
		})
	}
}

func TestLogInterfaceCommand(t *testing.T) {
	h := stub(t, nil, `if ! /sbin/ifconfig pflog0 >/dev/null 2>&1; then /sbin/ifconfig pflog0 create; fi
exec /sbin/ifconfig pflog0 up`)
	if err := h.EnableLogInterface(t.Context()); err != nil {
		t.Fatal(err)
	}
}
