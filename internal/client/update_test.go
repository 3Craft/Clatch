package client_test

import (
	"context"
	"errors"
	"testing"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/desktopupdate"
)

type fakeUpdater struct {
	checkErr, downloadErr, installErr error
	checks, downloads, installs       int
}

func (u *fakeUpdater) Check(context.Context) (desktopupdate.Release, error) {
	u.checks++
	return desktopupdate.Release{Tag: "v1.0.0"}, u.checkErr
}

func (u *fakeUpdater) Download(_ context.Context, r desktopupdate.Release, progress func(int)) ([]byte, error) {
	u.downloads++
	progress(42)
	return []byte(r.Tag), u.downloadErr
}

func (u *fakeUpdater) Install(r desktopupdate.Release, data []byte) error {
	if string(data) != r.Tag {
		panic("wrong release")
	}
	u.installs++
	return u.installErr
}

func updateController(t *testing.T, u *fakeUpdater) (*client.Controller, queue) {
	t.Helper()
	q := make(queue, 10)
	c := client.NewWindows(&testHost{loadErr: client.ErrVerifyPermission}, q.post)
	t.Cleanup(c.Close)
	original := desktopupdate.Version
	desktopupdate.Version = "v0.9.0"
	c.SetUpdater(u)
	desktopupdate.Version = original
	return c, q
}

func TestAppUpdateConfirmationAndCancellation(t *testing.T) {
	u := &fakeUpdater{}
	c, q := updateController(t, u)
	c.CheckForUpdates()
	c.CheckForUpdates()
	if !c.State().AppUpdate.Checking || c.State().Locked() {
		t.Fatal("read-only check blocked protection")
	}
	c.CancelUpdate()
	q.next(t)
	if c.State().AppUpdate.Checking || c.State().AppUpdate.Available() {
		t.Fatal("cancelled check applied")
	}
	c.CheckForUpdates()
	q.next(t)
	if u.checks != 2 || !c.State().Can(client.DownloadUpdate) || c.State().Problem != client.ErrVerifyPermission {
		t.Fatal("check changed protection feedback", c.State())
	}
	c.Request(client.DownloadUpdate, "v9.9.9")
	p := prompt(t, c, client.DownloadUpdate)
	if p.Summary != "v1.0.0" {
		t.Fatal("accepted a version supplied by caller")
	}
	c.Cancel()
	c.Confirm(p)
	if c.State().Locked() || u.downloads != 0 {
		t.Fatal("stale confirmation accepted")
	}
	c.Request(client.DownloadUpdate, "")
	c.Confirm(prompt(t, c, client.DownloadUpdate))
	q.next(t)
	if s := c.State(); s.Busy != client.DownloadUpdate || s.AppUpdate.Percent != 42 || s.Can(client.Pause) {
		t.Fatal(s)
	}
	c.CancelUpdate()
	q.next(t) // completed before cancel, but queued behind the user's click
	if !c.State().Can(client.DownloadUpdate) || u.installs != 0 || c.State().Exit {
		t.Fatal("cancelled download installed")
	}
	c.Request(client.DownloadUpdate, "")
	c.Confirm(prompt(t, c, client.DownloadUpdate))
	q.next(t)
	q.next(t)
	c.CancelUpdate()
	c.Edit("192.0.2.4")
	c.Request(client.ConfirmQuit, "")
	if s := c.State(); s.Busy != client.InstallUpdate || s.Prompt != nil || s.Edited() {
		t.Fatal("install interrupted", s)
	}
	q.next(t)
	if s := c.State(); !s.Exit || !s.AppUpdate.Installed || s.Busy != client.Idle || u.installs != 1 || s.Problem != client.ErrVerifyPermission {
		t.Fatal(s)
	}
}

func TestAppUpdateFailuresNeverRestart(t *testing.T) {
	for _, u := range []*fakeUpdater{{checkErr: desktopupdate.ErrNetwork}, {downloadErr: desktopupdate.ErrIntegrity}, {installErr: client.ErrCancelled}, {installErr: desktopupdate.ErrInstall}} {
		c, q := updateController(t, u)
		c.CheckForUpdates()
		q.next(t)
		if u.checkErr == nil {
			c.Request(client.DownloadUpdate, "")
			c.Confirm(prompt(t, c, client.DownloadUpdate))
			q.next(t)
			q.next(t)
			if u.downloadErr == nil {
				q.next(t)
			}
		}
		s := c.State()
		if s.Exit || s.Locked() || s.AppUpdate.Installed || (u.downloadErr != nil && u.installs != 0) {
			t.Fatal(s)
		}
		if errors.Is(u.installErr, client.ErrCancelled) {
			if !s.Can(client.DownloadUpdate) {
				t.Fatal("authorization could not be retried")
			}
		} else if s.AppUpdate.Problem == nil || s.Can(client.DownloadUpdate) {
			t.Fatal("failure hidden", s)
		}
	}
}

func TestUpdateGuards(t *testing.T) {
	for _, s := range []client.State{
		{Admin: true}, {Draft: "192.0.2.1"}, {WindowsCN: []string{"192.0.2.0/24"}}, {Retrying: true},
		{Mac: true, Status: client.Status{State: "pending"}}, {Linux: true, Status: client.Status{ExternalTrial: true}},
		{Status: client.Status{CanResume: true}}, {Status: client.Status{State: "paused"}},
		{Busy: client.UpdateComponents}, {Prompt: &client.Confirmation{Action: client.Pause}}, {Exit: true},
	} {
		s.AppUpdate = client.AppUpdate{Current: "v0.9.0", Release: desktopupdate.Release{Tag: "v1.0.0"}}
		if s.Can(client.DownloadUpdate) || s.Can(client.InstallUpdate) {
			t.Fatal("unsafe update permitted", s)
		}
	}
}
