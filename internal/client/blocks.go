package client

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

const (
	BlockLimit    = 500
	MaxBlockBatch = 128
)

var (
	ErrLogDisabled  = errors.New("log_denied disabled")
	ErrLogInterface = errors.New("pflog0 unavailable")
	ErrLogInactive  = errors.New("no active Clatch logging rules")
	ErrLogReader    = errors.New("update Clatch Sentinel to read the block log")
	ErrLogChanged   = errors.New("logging filters changed")
	ErrLogCapture   = errors.New("could not read Clatch block log")
)

// Block is the entire per-packet projection. No payload, command line,
// process path, raw rule or other system activity crosses the socket.
type Block struct {
	At                        time.Time
	Source, Target            netip.AddrPort
	Protocol, Interface, Rule string
	RuleNumber, Bytes         uint32
	FilterID                  uint64 `json:",omitempty"`
	Process                   string
	PID                       int
}

// The first batch confirms successful attachment. Empty batches thereafter
// let the reader detect disconnection even with no traffic.
type BlockBatch struct {
	Entries []Block
	Dropped uint32
}

type BlockSource interface {
	StreamBlocks(context.Context, func(BlockBatch) error) error
}

type logInterfaceEnabler interface {
	EnableLogInterface(context.Context) error
}

type BlockRow struct {
	ID uint64
	Block
}

type BlockState struct {
	Rows                          []BlockRow
	Dropped                       uint64
	Connecting, Live, Authorizing bool
	Problem                       error
}

// BlockLog belongs to the log window. Its independent lifetime and errors
// must never lock, invalidate or overwrite the protection controller.
type BlockLog struct {
	owner   *Controller
	source  BlockSource
	changed func(BlockState)
	state   BlockState
	cancel  context.CancelFunc
	next    uint64
	session uint64
}

func (c *Controller) NewBlockLog(changed func(BlockState)) *BlockLog {
	source, _ := c.settings.(BlockSource)
	return &BlockLog{owner: c, source: source, changed: changed}
}

func (l *BlockLog) Start() { l.start(false) }

// EnableInterface follows an explicit confirmation, never a read or retry.
func (l *BlockLog) EnableInterface() {
	if errors.Is(l.state.Problem, ErrLogInterface) && !l.owner.state.Locked() {
		l.start(true)
	}
}

func (l *BlockLog) start(enable bool) {
	if l.owner.closed || l.cancel != nil || l.source == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.session++
	session := l.session
	l.state.Authorizing, l.state.Connecting, l.state.Problem = enable, true, nil
	l.changed(l.state)
	go func() {
		defer cancel()
		// Keep at most one pending UI delivery even when the window is busy.
		emit := func(batch BlockBatch) error {
			done := make(chan struct{})
			l.owner.dispatch(func() {
				defer close(done)
				if !l.owner.closed && session == l.session {
					l.receive(batch)
				}
			})
			select {
			case <-done:
				return ctx.Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		var err error
		if enable {
			if h, ok := l.source.(logInterfaceEnabler); ok {
				err = h.EnableLogInterface(ctx)
			} else {
				err = ErrLogInterface
			}
		}
		if err == nil && ctx.Err() == nil {
			err = l.source.StreamBlocks(ctx, emit)
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = ErrLogCapture
		}
		l.owner.dispatch(func() {
			if !l.owner.closed && session == l.session {
				l.cancel = nil
				l.state.Authorizing, l.state.Connecting, l.state.Live = false, false, false
				l.state.Problem = err
				l.changed(l.state)
			}
		})
	}()
}

func (l *BlockLog) receive(batch BlockBatch) {
	s := &l.state
	if s.Live && len(batch.Entries) == 0 && batch.Dropped == 0 {
		return
	}
	s.Authorizing, s.Connecting, s.Live = false, false, true
	s.Dropped += uint64(batch.Dropped)
	if n := len(batch.Entries); n != 0 {
		rows := make([]BlockRow, min(BlockLimit, n+len(s.Rows)))
		for i := range min(n, len(rows)) {
			rows[i] = BlockRow{ID: l.next + uint64(n-i), Block: batch.Entries[n-1-i]}
		}
		l.next += uint64(n)
		if n < len(rows) {
			copy(rows[n:], s.Rows)
		}
		s.Rows = rows
	}
	l.changed(*s)
}

func (l *BlockLog) Clear() {
	l.state.Rows, l.state.Dropped = nil, 0
	l.changed(l.state)
}

func (l *BlockLog) Stop() {
	l.session++
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	l.state.Authorizing, l.state.Connecting, l.state.Live = false, false, false
	l.state.Problem = nil
	l.changed(l.state)
}

func (l *BlockLog) Close() {
	l.state = BlockState{}
	l.Stop()
}
