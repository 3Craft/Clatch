//go:build windows && (amd64 || arm64)

package winhost

import (
	"context"
	"errors"
	"os"
	"syscall"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/winguard"
	"golang.org/x/sys/windows"
)

var _ client.BlockSource = (*Host)(nil)

func (h *Host) StreamBlocks(ctx context.Context, emit func(client.BlockBatch) error) error {
	err := winguard.StreamDrops(ctx, func(drops []winguard.Drop, missed uint32) error {
		batch := client.BlockBatch{Entries: make([]client.Block, len(drops)), Dropped: missed}
		for i, d := range drops {
			rule := "deny_destination"
			if d.Target.Addr().Is6() {
				rule = "deny_ipv6"
			}
			batch.Entries[i] = client.Block{
				At: d.At, Source: d.Source, Target: d.Target, Protocol: d.Protocol,
				Process: d.App, Rule: rule, FilterID: d.FilterID,
			}
		}
		return emit(batch)
	})
	switch {
	case errors.Is(err, os.ErrPermission):
		return client.ErrVerifyPermission
	case errors.Is(err, winguard.ErrNotInstalled):
		return client.ErrLogInactive
	case errors.Is(err, winguard.ErrEventsDisabled), errors.Is(err, syscall.Errno(windows.FWP_E_NET_EVENTS_DISABLED)):
		return client.ErrLogDisabled
	case errors.Is(err, winguard.ErrFiltersChanged):
		return client.ErrLogChanged
	}
	return err
}
