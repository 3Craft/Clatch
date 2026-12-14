package maccli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/identity"
	"clatch-gateway/internal/macreader/protocol"
	"golang.org/x/sys/unix"
)

const (
	readerSocket  = "/private/var/run/" + identity.Reader + ".sock"
	readerJob     = "/Library/LaunchDaemons/" + identity.Reader + ".plist"
	legacySocket  = "/private/var/run/" + identity.LegacyReader + ".sock"
	readerTimeout = 12 * time.Second
	maxReply      = 8 << 20
)

// Check both directions. File permissions alone do not authenticate the
// listener to the desktop or restrict a socket whose mode has been changed.
func peerIs(conn *net.UnixConn, uid uint32) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	match := false
	err = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		match = err == nil && cred.Uid == uid
	})
	return err == nil && match
}

func queryReader(ctx context.Context, action string) (reply, error) {
	return querySocket(ctx, action, true)
}

// CheckReader tests the newly installed endpoint as the desktop account.
// A reply from the legacy reader must never approve its own removal.
func CheckReader(ctx context.Context) error {
	h := Host{query: func(ctx context.Context, action string) (reply, error) {
		return querySocket(ctx, action, false)
	}}
	_, err := h.Status(ctx)
	return err
}

// ReaderSocketStale is used only for an already unloaded, verified job.
// Refuse to unlink a live socket or one that the desktop user cannot test.
func ReaderSocketStale(ctx context.Context, label string) bool {
	switch label {
	case identity.Reader:
		return socketStale(ctx, readerSocket)
	case identity.LegacyReader:
		return socketStale(ctx, legacySocket)
	default:
		return false
	}
}

func socketStale(ctx context.Context, path string) bool {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "unix", path)
	if err == nil {
		conn.Close()
		return false
	}
	return errors.Is(err, unix.ECONNREFUSED)
}

func querySocket(ctx context.Context, action string, allowLegacy bool) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, readerTimeout)
	defer cancel()
	conn, err := connectReader(ctx, allowLegacy, readerSocket, readerJob, legacySocket)
	if err != nil {
		return reply{}, client.ErrReaderUnavailable
	}
	defer conn.Close()
	return exchange(ctx, conn.(*net.UnixConn), 0, action)
}

// A desktop upgrade may precede the authorized reader upgrade. Never fall
// back on denied access, a failed handshake, or a broken new installation.
func connectReader(ctx context.Context, allowLegacy bool, socket, job, old string) (net.Conn, error) {
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "unix", socket)
	if allowLegacy && errors.Is(err, os.ErrNotExist) {
		_, sockErr := os.Lstat(socket)
		_, jobErr := os.Lstat(job)
		if errors.Is(sockErr, os.ErrNotExist) && errors.Is(jobErr, os.ErrNotExist) {
			return d.DialContext(ctx, "unix", old)
		}
	}
	return conn, err
}

func exchange(ctx context.Context, conn *net.UnixConn, uid uint32, action string) (reply, error) {
	if !peerIs(conn, uid) {
		return reply{}, client.ErrReaderUnavailable
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return reply{}, client.ErrReaderUnavailable
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := io.WriteString(conn, action); err != nil || conn.CloseWrite() != nil {
		return reply{}, client.ErrReaderUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxReply+1))
	if err != nil || len(data) == 0 || len(data) > maxReply {
		return reply{}, client.ErrReaderUnavailable
	}
	var r reply
	if json.Unmarshal(data, &r) != nil || (r.Status == nil && r.List == nil && r.Explanation == nil && r.Plan == nil) {
		return reply{}, client.ErrReaderQuery
	}
	return r, nil
}

// ServeReader accepts a listening socket from launchd (inetd Wait=true).
// Serialize the probes alongside at most one log stream. launchd owns the socket.
func ServeReader(file *os.File, uid uint32, query func(context.Context, string) ([]byte, error), stream blockStream) error {
	ln, err := net.FileListener(file)
	if err != nil {
		return err
	}
	defer ln.Close()
	socket, ok := ln.(*net.UnixListener)
	if !ok {
		return client.ErrReaderUnavailable
	}
	active := make(chan struct{}, 1)
	for {
		if err := socket.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return err
		}
		conn, err := socket.AcceptUnix()
		if err != nil {
			if os.IsTimeout(err) {
				if len(active) != 0 {
					continue
				}
				return nil
			}
			return err
		}
		serveQuery(conn, uid, query, func(conn *net.UnixConn) {
			// Allow a just-closed window's previous heartbeat to fail.
			select {
			case active <- struct{}{}:
				go func() {
					defer func() { <-active }()
					serveBlocks(conn, stream)
				}()
			case <-time.After(2 * time.Second):
				conn.Close()
			}
		})
	}
}

func serveQuery(conn *net.UnixConn, uid uint32, read func(context.Context, string) ([]byte, error), start func(*net.UnixConn)) {
	if !peerIs(conn, uid) || conn.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
		conn.Close()
		return
	}
	// One request followed by EOF, at most a verb and an IPv4 literal.
	const maxQuery = len(protocol.ExplainPrefix + "255.255.255.255")
	data, err := io.ReadAll(io.LimitReader(conn, int64(maxQuery+1)))
	if err == nil && string(data) == "blocks" && start != nil {
		start(conn)
		return
	}
	defer conn.Close()
	action := string(data)
	if _, explain := protocol.ExplainAddress(action); err != nil || len(data) > maxQuery || (action != "status" && action != "show" && action != "plan" && !explain) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), readerTimeout)
	defer cancel()
	r, err := project(ctx, action, read)
	if err != nil {
		// Never expose internal diagnostics to a client.
		r = reply{}
	}
	if conn.SetWriteDeadline(time.Now().Add(2*time.Second)) == nil {
		_ = json.NewEncoder(conn).Encode(r)
	}
}

func project(ctx context.Context, verb string, read func(context.Context, string) ([]byte, error)) (reply, error) {
	data, err := read(ctx, verb)
	if err != nil {
		return reply{}, err
	}
	switch verb {
	case "status":
		return statusReply(data)
	case "show":
		return listReply(data)
	case "plan":
		return planReply(data)
	default:
		ip, ok := protocol.ExplainAddress(verb)
		if !ok {
			return reply{}, client.ErrReaderQuery
		}
		out, err := client.DecodeExplain(data, ip, "macos")
		if err != nil {
			return reply{}, err
		}
		return reply{Explanation: &out}, nil
	}
}
