package maccli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"clatch-gateway/internal/client"
)

var _ client.BlockSource = (*Host)(nil)

type blockStream func(context.Context, func(client.BlockBatch) error) error

type logMessage struct {
	Batch *client.BlockBatch `json:"batch,omitempty"`
	Error string             `json:"error,omitempty"`
}

func serveBlocks(conn *net.UnixConn, stream blockStream) {
	defer conn.Close()
	encoder := json.NewEncoder(conn)
	send := func(msg logMessage) error {
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		return encoder.Encode(msg)
	}
	err := stream(context.Background(), func(batch client.BlockBatch) error {
		return send(logMessage{Batch: &batch})
	})
	// Internal errors may contain paths or command output.
	code := "capture"
	switch {
	case errors.Is(err, client.ErrLogDisabled):
		code = "disabled"
	case errors.Is(err, client.ErrLogInterface):
		code = "interface"
	case errors.Is(err, client.ErrLogInactive):
		code = "inactive"
	}
	_ = send(logMessage{Error: code})
}

func (h *Host) EnableLogInterface(ctx context.Context) error {
	_, err := h.authorized(ctx, request{action: "enable-pflog"})
	return err
}

func (h *Host) StreamBlocks(ctx context.Context, emit func(client.BlockBatch) error) error {
	d := net.Dialer{Timeout: readerTimeout}
	conn, err := d.DialContext(ctx, "unix", readerSocket)
	if err != nil {
		return client.ErrReaderUnavailable
	}
	defer conn.Close()
	return readBlocks(ctx, conn.(*net.UnixConn), 0, emit)
}

func readBlocks(ctx context.Context, conn *net.UnixConn, uid uint32, emit func(client.BlockBatch) error) error {
	if !peerIs(conn, uid) {
		return client.ErrReaderUnavailable
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if conn.SetWriteDeadline(time.Now().Add(readerTimeout)) != nil {
		return client.ErrReaderUnavailable
	}
	if _, err := io.WriteString(conn, "blocks"); err != nil || conn.CloseWrite() != nil {
		return client.ErrReaderUnavailable
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(nil, 256<<10)
	connected := false
	for {
		if conn.SetReadDeadline(time.Now().Add(readerTimeout)) != nil || !scanner.Scan() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !connected && scanner.Err() == nil {
				return client.ErrLogReader
			}
			return client.ErrLogCapture
		}
		var msg logMessage
		if json.Unmarshal(scanner.Bytes(), &msg) != nil {
			return client.ErrReaderQuery
		}
		switch msg.Error {
		case "disabled":
			return client.ErrLogDisabled
		case "interface":
			return client.ErrLogInterface
		case "inactive":
			return client.ErrLogInactive
		case "":
		default:
			return client.ErrLogCapture
		}
		if msg.Batch == nil || len(msg.Batch.Entries) > client.MaxBlockBatch {
			return client.ErrReaderQuery
		}
		for _, entry := range msg.Batch.Entries {
			if entry.At.IsZero() || !entry.Source.IsValid() || !entry.Target.IsValid() || entry.Protocol == "" || entry.Interface == "" {
				return client.ErrReaderQuery
			}
		}
		if !connected || len(msg.Batch.Entries) > 0 || msg.Batch.Dropped != 0 {
			if err := emit(*msg.Batch); err != nil {
				return err
			}
			connected = true
		}
	}
}
