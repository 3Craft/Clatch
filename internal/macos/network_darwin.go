package macos

import (
	"context"
	"errors"
	"os"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// A notification only schedules verification of the installed policy. Never
// pick an uplink or use message data to change the trusted interface set.
// Include scoped routes on secondary links. Ignore cache and neighbor churn.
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
			if r, ok := msg.(*route.RouteMessage); ok && r.Flags&(unix.RTF_LLINFO|unix.RTF_WASCLONED) == 0 {
				return true
			}
		}
	}
	return false
}

// NetworkChanges listens on all interfaces, including tunnels and standby
// links, for the lifetime of clatch watch.
func (Driver) NetworkChanges(ctx context.Context) <-chan struct{} {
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
			// If the kernel dropped messages, recover by verifying all rules.
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				return
			}
			if err != nil || routeWake(buf[:n]) {
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}
	}()
	return wake
}
