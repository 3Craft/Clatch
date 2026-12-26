package client

import (
	"context"
	"errors"

	"clatch-gateway/internal/desktopupdate"
)

// DesktopUpdater runs off the UI thread. Installation receives only verified
// bytes, after the controller has accepted the download on the UI thread.
type DesktopUpdater interface {
	Check(context.Context) (desktopupdate.Release, error)
	Download(context.Context, desktopupdate.Release, func(int)) ([]byte, error)
	Install(desktopupdate.Release, []byte) error
}

type AppUpdate struct {
	Current             string
	Release             desktopupdate.Release
	Checking, Installed bool
	Percent             int
	Problem             error
}

func (s State) UpdatingDesktop() bool {
	return s.Busy == DownloadUpdate || s.Busy == InstallUpdate || s.AppUpdate.Installed
}

func (u AppUpdate) Available() bool {
	return !u.Checking && u.Problem == nil && !u.Installed && u.Release.NewerThan(u.Current)
}

func (c *Controller) SetUpdater(updater DesktopUpdater) {
	c.updater = updater
	c.state.AppUpdate.Current = desktopupdate.Version
}

// A read-only check must not reset protection feedback, lock the editor or
// cause a Linux authorization prompt. It is only started by an explicit click.
func (c *Controller) CheckForUpdates() {
	if c.closed || c.updater == nil || c.state.Locked() || c.cancelUpdate != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelUpdate = cancel
	c.state.AppUpdate = AppUpdate{Current: c.state.AppUpdate.Current, Checking: true}
	c.publish()
	go func() {
		release, err := c.updater.Check(ctx)
		c.dispatch(func() {
			defer cancel()
			if c.closed || ctx.Err() != nil {
				return
			}
			c.cancelUpdate = nil
			u := &c.state.AppUpdate
			u.Checking, u.Release, u.Problem = false, release, err
			c.publish()
		})
	}()
}

func (c *Controller) CancelUpdate() {
	if c.cancelUpdate == nil {
		return
	}
	c.cancelUpdate()
	c.cancelUpdate = nil
	u := &c.state.AppUpdate
	u.Checking, u.Percent = false, 0
	if c.state.Busy == DownloadUpdate {
		c.state.Busy = Idle
	}
	if !c.closed {
		c.publish()
	}
}

func (c *Controller) downloadUpdate(tag string) {
	r := c.state.AppUpdate.Release
	if c.updater == nil || tag != r.Tag || !c.state.Can(DownloadUpdate) {
		c.publish()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelUpdate = cancel
	c.stopRecovery()
	c.state.Busy = DownloadUpdate
	c.publish()
	go func() {
		data, err := c.updater.Download(ctx, r, func(percent int) {
			c.dispatch(func() {
				if ctx.Err() == nil && !c.closed && c.state.Busy == DownloadUpdate {
					c.state.AppUpdate.Percent = percent
					c.publish()
				}
			})
		})
		c.dispatch(func() {
			defer cancel()
			// Even a completed network request can have been cancelled
			// while waiting for the main thread to process its result.
			if ctx.Err() != nil || c.closed {
				return
			}
			c.cancelUpdate = nil
			c.state.Busy = Idle
			u := &c.state.AppUpdate
			u.Percent = 0
			if err != nil || u.Release != r || !c.state.Can(DownloadUpdate) {
				u.Problem = err
				c.publish()
				return
			}
			c.installUpdate(r, data)
		})
	}()
}

// File replacement cannot be interrupted. The normal quit, tray and
// keyboard guards all respect Busy.
func (c *Controller) installUpdate(r desktopupdate.Release, data []byte) {
	c.state.Busy = InstallUpdate
	c.publish()
	go func() {
		err := c.updater.Install(r, data)
		c.dispatch(func() {
			if c.closed {
				return
			}
			c.state.Busy = Idle
			if err == nil {
				c.state.AppUpdate.Installed = true
				c.state.Exit = true
			} else if !errors.Is(err, ErrCancelled) {
				c.state.AppUpdate.Problem = err
			}
			c.publish()
		})
	}()
}
