package ui

import (
	"context"
	"testing"
	"time"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	"clatch-gateway/internal/desktopupdate"
	"github.com/egoist/mygo/ui"
)

type updateFixture struct{ installed bool }

func (*updateFixture) Check(context.Context) (desktopupdate.Release, error) {
	return desktopupdate.Release{Tag: "v0.14.1", Package: desktopupdate.Asset{Name: "clatch-desktop-darwin-arm64-adhoc.zip", Size: 12565747}}, nil
}
func (*updateFixture) Download(_ context.Context, _ desktopupdate.Release, progress func(int)) ([]byte, error) {
	progress(64)
	return []byte("verified package"), nil
}
func (u *updateFixture) Install(r desktopupdate.Release, data []byte) error {
	u.installed = r.Tag == "v0.14.1" && string(data) == "verified package"
	return nil
}

func TestSettingsUpdateFlow(t *testing.T) {
	for _, lang := range []string{"en", "zh"} {
		t.Run(lang, func(t *testing.T) {
			l := i18n.Locale(lang == "zh")
			queue := make(chan func(), 5)
			next := func() {
				t.Helper()
				select {
				case f := <-queue:
					f()
				case <-time.After(3 * time.Second):
					t.Fatal("update worker stalled")
				}
			}
			c := client.NewMac(testMac{&fixture{lang: lang}}, func(f func()) { queue <- f })
			t.Cleanup(c.Close)
			u := &updateFixture{}
			original := desktopupdate.Version
			desktopupdate.Version = "v0.14.0"
			c.SetUpdater(u)
			desktopupdate.Version = original
			m := New(c)
			notes := false
			m.ReleaseNotes = func() { notes = true }
			c.Observe(m.Update)
			tt := ui.NewTester(m.Panel, 760, 580)
			tt.SetDark(lang == "zh")
			tt.SetScale(1.5)
			click(t, tt, l.Text("Settings", "设置"))
			if !tt.HasText("v0.14.0") || len(queue) != 0 {
				t.Fatal(tt.Texts())
			}
			click(t, tt, l.Text("Check for updates", "检查更新"))
			if !tt.HasText(l.Text("Cancel check", "取消检查")) {
				t.Fatal(tt.Texts())
			}
			next()
			click(t, tt, l.Text("Release notes", "发行说明"))
			if !notes || !tt.HasText("12.6 MB") {
				t.Fatal(tt.Texts())
			}
			update := l.Text("Update and restart…", "更新并重启…")
			click(t, tt, update)
			tt.Advance(time.Second)
			if !tt.Focused(l.Text("Cancel", "取消")) || !tt.HasText("Apple") || !tt.HasText("Clatch Sentinel") {
				t.Fatal(tt.Texts())
			}
			tt.Key(0, ui.KeyEnter)
			if c.State().Locked() {
				t.Fatal("default confirmation failed to cancel")
			}
			click(t, tt, update)
			tt.Advance(time.Second)
			click(t, tt, l.Text("Download and restart", "下载并重启"))
			next()
			tt.Key(ui.Cmd, ui.Key1)
			tt.Frame()
			if !tt.HasText("64%") || !tt.HasText(l.Text("Cancel download", "取消下载")) {
				t.Fatal(tt.Texts())
			}
			next()
			if tt.HasText(l.Text("Cancel download", "取消下载")) {
				t.Fatal("install can be interrupted")
			}
			next()
			if !u.installed || !c.State().Exit || !c.State().AppUpdate.Installed {
				t.Fatal(c.State())
			}
		})
	}
}

func TestUpdateStatesAtMinimumSize(t *testing.T) {
	for _, lang := range []string{"en", "zh"} {
		l := i18n.Locale(lang == "zh")
		for _, platform := range []string{"macos", "windows", "linux"} {
			m, tt := setup(t, platform, lang, 3)
			tt.Resize(760, 580)
			tt.SetDark(true)
			m.Navigate(Settings)
			st := m.Control.State()
			for _, u := range []client.AppUpdate{
				{Current: "v0.14.0", Release: desktopupdate.Release{Tag: "v0.14.0"}},
				{Current: "dev", Release: desktopupdate.Release{Tag: "v0.15.0"}},
				{Current: "v0.14.0", Problem: desktopupdate.ErrNetwork},
				{Current: "v0.14.0", Problem: desktopupdate.ErrIntegrity},
				{Current: "v0.14.0", Release: desktopupdate.Release{Tag: "v0.15.0"}},
			} {
				st.AppUpdate = u
				m.Update(st)
				tt.Frame()
				if !tt.HasText(l.UpdateStatus(st)) || tt.HasText(l.Text("Update and restart…", "更新并重启…")) != u.Available() || len(tt.Untracked()) != 0 {
					t.Fatal(tt.Texts(), tt.Untracked())
				}
				if st.Admin && u.Available() && !tt.HasText(l.UpdateBlocker(st)) {
					t.Fatal(tt.Texts())
				}
			}
		}
	}
}
