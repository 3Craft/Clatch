package client_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"clatch-gateway/internal/client"
)

type logHost struct {
	*testHost
	stream  func(context.Context, func(client.BlockBatch) error) error
	enabled int
}

func (h *logHost) StreamBlocks(ctx context.Context, emit func(client.BlockBatch) error) error {
	return h.stream(ctx, emit)
}

func (h *logHost) EnableLogInterface(context.Context) error { h.enabled++; return nil }

func TestBlockLogLifetime(t *testing.T) {
	q := make(queue, 4)
	h := &logHost{testHost: &testHost{status: client.Status{State: "healthy"}}}
	c := client.NewMac(h, q.post)
	defer c.Close()
	c.Request(client.Refresh, "")
	q.next(t)
	var st client.BlockState
	log := c.NewBlockLog(func(s client.BlockState) { st = s })
	h.stream = func(context.Context, func(client.BlockBatch) error) error { return client.ErrLogInterface }
	log.Start()
	log.Start()
	q.next(t)
	if !errors.Is(st.Problem, client.ErrLogInterface) || h.enabled != 0 || c.State().Problem != nil || c.State().Status.State != "healthy" {
		t.Fatal(st, c.State())
	}
	stopped := make(chan struct{})
	h.stream = func(ctx context.Context, emit func(client.BlockBatch) error) error {
		defer close(stopped)
		for i := range 5 {
			batch := client.BlockBatch{Dropped: 1, Entries: make([]client.Block, 110)}
			for j := range batch.Entries {
				batch.Entries[j].PID = i*110 + j
			}
			if err := emit(batch); err != nil {
				return err
			}
		}
		<-ctx.Done()
		return ctx.Err()
	}
	log.EnableInterface()
	if !st.Authorizing || c.State().Locked() {
		t.Fatal(st)
	}
	q.next(t)
	first := st.Rows
	for range 4 {
		q.next(t)
	}
	if !st.Live || st.Dropped != 5 || len(st.Rows) != client.BlockLimit || st.Rows[0].PID != 549 || st.Rows[499].PID != 50 || st.Rows[0].ID != 550 || first[0].PID != 109 || h.enabled != 1 {
		t.Fatal("bad retention or immutable snapshot")
	}
	log.Stop()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("still subscribed")
	}
	if st.Live || len(st.Rows) != 500 {
		t.Fatal("stopped log should remain readable")
	}
	log.Clear()
	if st.Rows != nil || st.Dropped != 0 {
		t.Fatal(st)
	}
	h.stream = func(ctx context.Context, emit func(client.BlockBatch) error) error {
		return emit(client.BlockBatch{Entries: []client.Block{{PID: 99}}})
	}
	log.Start()
	select {
	case pending := <-q:
		log.Close()
		pending()
	case <-time.After(2 * time.Second):
		t.Fatal("missing update")
	}
	if st.Live || st.Connecting || len(st.Rows) > 0 {
		t.Fatal("late callback repopulated closed window")
	}
}

func TestWindowsBlockLogUsesItsOwnSession(t *testing.T) {
	q := make(queue, 4)
	h := &logHost{testHost: &testHost{admin: true}}
	h.stream = func(ctx context.Context, emit func(client.BlockBatch) error) error {
		if err := emit(client.BlockBatch{Entries: []client.Block{{FilterID: 1 << 38, Process: "proxy.exe"}}}); err != nil {
			return err
		}
		return client.ErrLogChanged
	}
	c := client.NewWindows(h, q.post)
	defer c.Close()
	c.Edit("192.0.2.1")
	var st client.BlockState
	log := c.NewBlockLog(func(s client.BlockState) { st = s })
	log.Start()
	q.next(t)
	if !st.Live || len(st.Rows) != 1 || st.Rows[0].FilterID != 1<<38 {
		t.Fatal(st)
	}
	q.next(t)
	if !errors.Is(st.Problem, client.ErrLogChanged) || st.Live || c.State().Problem != nil || c.State().Locked() || !c.State().Edited() {
		t.Fatal(st, c.State())
	}
	log.Close()
	if st.Rows != nil || st.Problem != nil {
		t.Fatal("closed Windows log retained events", st)
	}
}
