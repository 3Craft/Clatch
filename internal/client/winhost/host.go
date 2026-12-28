package winhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
	"clatch-gateway/internal/winguard"
)

const guardTimeout = 30 * time.Second
const settingsLabel = `%LOCALAPPDATA%\Clatch\windows.json`

// Host keeps native calls at the edge. Tests can exercise persistence and
// session lifetimes without opening WFP or reading a user's settings.
type Host struct {
	configPath       func() (string, error)
	roamingConfigDir func() (string, error)
	executable       func() (string, error)
	proxyServer      func() string
	apply            func(context.Context, winguard.Config) (winguard.Report, error)
	verify           func(context.Context, winguard.Config) (winguard.Report, error)
	remove           func(context.Context) (winguard.Report, error)
	pause            func(context.Context, winguard.Config, time.Duration, func(time.Time), func(error)) error
}

func (h *Host) ConfigPath() (string, error) {
	// The UI does not need to display the user's Windows account name.
	if _, err := h.configPath(); err != nil {
		return "", err
	}
	return settingsLabel, nil
}

func (h *Host) LoadEntries() (draft client.WindowsDraft, source string, err error) {
	path, err := h.configPath()
	if err != nil {
		return draft, "", err
	}
	exe, err := h.executable()
	if err != nil {
		return draft, settingsLabel, err
	}
	draft, source, err = loadFrom(path, filepath.Join(filepath.Dir(exe), "windows.json"))
	if source == path {
		source = settingsLabel
	}
	return draft, source, err
}

func (*Host) DownloadGeoIPCN(ctx context.Context, previous []string) ([]string, error) {
	return policy.DownloadGeoIPCN(ctx, previous, nil)
}

func (*Host) PreviewEntries(draft client.WindowsDraft) (winguard.Report, error) {
	return PreviewEntries(draft)
}

func (h *Host) SaveEntries(draft client.WindowsDraft) error {
	return h.save(draftConfig(draft))
}

func (h *Host) save(cfg winguard.Config) error {
	if _, err := winguard.Plan(cfg); err != nil {
		return err
	}
	path, err := h.configPath()
	if err != nil {
		return err
	}
	return saveConfig(path, cfg)
}

// ApplyEntries saves the approved draft atomically before touching WFP.
// A failed WFP transaction leaves that draft available for correction.
func (h *Host) ApplyEntries(ctx context.Context, draft client.WindowsDraft) (winguard.Report, error) {
	if err := ctx.Err(); err != nil {
		return winguard.Report{}, err
	}
	cfg := draftConfig(draft)
	if err := h.save(cfg); err != nil {
		return winguard.Report{}, fmt.Errorf("save windows.json: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	report, err := h.apply(ctx, cfg)
	if err != nil {
		return report, fmt.Errorf("%w: %w", client.ErrSaved, err)
	}
	return report, nil
}

func (h *Host) VerifyEntries(ctx context.Context, draft client.WindowsDraft) (winguard.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	report, err := h.verify(ctx, draftConfig(draft))
	// Missing permissions and drift must never be presented as "off".
	if errors.Is(err, winguard.ErrNotInstalled) {
		return report, nil
	}
	if errors.Is(err, os.ErrPermission) {
		return report, fmt.Errorf("%w: %w", client.ErrVerifyPermission, err)
	}
	return report, err
}

// RemoveGuard must work even with a missing or corrupt draft.
func (h *Host) RemoveGuard(ctx context.Context) (winguard.Report, error) {
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	return h.remove(ctx)
}

// TimedPause is intentionally not subject to guardTimeout. The caller owns
// the context for the lifetime of the dynamic WFP session. Returning early
// would lose notification of a failed close while the guard is still paused.
func (h *Host) TimedPause(ctx context.Context, draft client.WindowsDraft, duration time.Duration, started func(time.Time), closingError func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return h.pause(ctx, draftConfig(draft), duration, started, closingError)
}
