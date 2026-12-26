package ui

import (
	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

func (m *Model) updatingDesktop() bool { return m.state.Get().UpdatingDesktop() }

func (m *Model) checkUpdateButton(l i18n.Locale) {
	t := l.Text
	ui.Show(func() bool { return m.state.Get().AppUpdate.Checking }, func() {
		ui.Button(t("Cancel check", "取消检查")).OnClick(m.Control.CancelUpdate)
	}, func() {
		ui.Show(func() bool { return m.state.Get().Busy == client.DownloadUpdate }, func() {
			ui.Button(t("Cancel download", "取消下载")).OnClick(m.Control.CancelUpdate)
		}, func() {
			ui.Button(t("Check for updates", "检查更新")).Disabled(m.locked).OnClick(m.Control.CheckForUpdates)
		})
	})
}

func (m *Model) updateStatus(l i18n.Locale) {
	t := l.Text
	running := func() bool {
		st := m.state.Get()
		return st.AppUpdate.Checking || st.UpdatingDesktop()
	}
	ui.Show(func() bool {
		u := m.state.Get().AppUpdate
		return m.JustUpdated || u.Checking || u.Problem != nil || u.Release.Tag != ""
	}, func() {
		ui.Column().Style(s.Gap(9), s.Padding(12, 16), s.Radius(10), s.Background(func() s.Color {
			if m.state.Get().AppUpdate.Problem != nil {
				return faint
			}
			return tint
		})).Children(func() {
			ui.Row().Style(s.Gap(10)).Children(func() {
				ui.Text(func() string {
					return l.UpdateStatus(*m.state.Get())
				}).Style(grow, s.FontSize(14), s.FontWeight(s.Semibold), s.TextColor(func() s.Color {
					if m.state.Get().AppUpdate.Problem != nil {
						return s.Palette.Danger
					}
					return accent
				}))
				ui.Show(func() bool { return !running() }, func() {
					ui.Button(t("Release notes", "发行说明")).Style(plain).OnClick(m.ReleaseNotes)
					ui.Show(func() bool { return m.state.Get().AppUpdate.Available() }, func() {
						ui.PrimaryButton(t("Update and restart…", "更新并重启…")).Disabled(func() bool {
							return m.savingKeys.Get() || !m.state.Get().Can(client.DownloadUpdate)
						}).OnClick(m.action(client.DownloadUpdate))
					})
				})
			})
			ui.Show(running, func() {
				ui.ProgressBar(func() float64 {
					st := m.state.Get()
					if st.Busy == client.DownloadUpdate {
						return float64(st.AppUpdate.Percent) / 100
					}
					return -1
				}).Label(t("Update progress", "更新进度")).Style(s.Width(s.Fill))
			})
			ui.Show(func() bool {
				st := m.state.Get()
				return st.AppUpdate.Available() && !running() && l.UpdateBlocker(*st) != ""
			}, func() {
				ui.Text(func() string { return l.UpdateBlocker(*m.state.Get()) }).Style(caption)
			})
		})
	})
}
