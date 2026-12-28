//go:build darwin || (windows && (amd64 || arm64)) || (linux && !android && (amd64 || arm64))

package shell

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	desktop "clatch-gateway/apps/desktop/internal/ui"
	"clatch-gateway/internal/client"
)

func TestObsoleteReconnectSettingsAreIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	legacy := `{"Recovery":{"Node":"node.example.org","FastReconnect":true,"DetectMihomo":true}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	o, err := readOptions(path)
	if err != nil || o.Recovery.Node != "node.example.org" {
		t.Fatal(o, err)
	}
	if err := writeOptions(path, o); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("FastReconnect")) || bytes.Contains(data, []byte("DetectMihomo")) {
		t.Fatal(string(data), err)
	}
}

func TestObsoleteScoreSettingsAreIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	legacy := `{"Theme":"dark","RememberScoreKeys":true,"ScoreSettings":{"ExpectedIP":"1.1.1.1","Country":"US","DirectIP":"9.9.9.9","Proxy":"127.0.0.1:7890"}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	o, err := readOptions(path)
	if err != nil || o.Theme != "dark" || !o.ShowTrayIcon {
		t.Fatal(o, err)
	}
	if err := writeOptions(path, o); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("ScoreSettings")) || bytes.Contains(data, []byte("RememberScoreKeys")) {
		t.Fatal(string(data), err)
	}
}

func TestIconDefaultsAndMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	want := desktop.Options{Theme: "system", ShowTrayIcon: true}
	if got, err := readOptions(path); err != nil || got != want {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(path, []byte(`{"Theme":"dark","Notify":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	want.Theme, want.Notify = "dark", true
	if got, err := readOptions(path); err != nil || got != want {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(path, []byte(`{"ShowTrayIcon":false,"Theme":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readOptions(path); err == nil || got != desktop.DefaultOptions() {
		t.Fatal(got, err)
	}
}

func TestIconPreferencesAndWindowCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "appearance.json")
	for _, hide := range []bool{false, true} {
		for _, show := range []bool{false, true} {
			want := desktop.Options{Theme: "light", HideDockIcon: hide, ShowTrayIcon: show, Notify: true}
			if err := writeOptions(path, want); err != nil {
				t.Fatal(err)
			}
			got, err := readOptions(path)
			if err != nil || got != want {
				t.Fatal(got, err)
			}
			for _, st := range []client.State{{Mac: true}, {Linux: true}, {}} {
				opts := mainOptions(st, got, func() {})
				if opts.SkipTaskbar != (hide && !st.Mac) || opts.Hidden {
					t.Fatalf("unexpected window visibility for %+v on Mac=%t Linux=%t", got, st.Mac, st.Linux)
				}
			}
		}
	}
}

func TestAppearanceStorageDoesNotOwnLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Clatch", "appearance.json")
	if got, err := readOptions(path); err != nil || got.Theme != "system" {
		t.Fatal(got, err)
	}
	for _, theme := range []string{"dark", "light", "unknown"} {
		if err := writeOptions(path, desktop.Options{Theme: theme, Login: true, Notify: true}); err != nil {
			t.Fatal(err)
		}
		want := theme
		if want == "unknown" {
			want = "system"
		}
		if got, err := readOptions(path); err != nil || got.Theme != want || got.Login || !got.Notify {
			t.Fatal(got, err)
		}
	}
}

func TestNoTrayKeepsWindowReachable(t *testing.T) {
	var a application
	a.updateTray(client.State{}, false)
	a.closeTray()
	if a.canHide() {
		t.Fatal("cannot hide the window without a tray")
	}
}

func TestTrialAndPauseExpireWithNoAutomaticElevation(t *testing.T) {
	for _, kind := range []string{"pending", "paused"} {
		now := time.Now()
		st := client.State{Linux: true, Updated: now, Status: client.Status{State: kind, ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}}
		at := expiryCheckAt(st)
		if !at.After(now) {
			t.Fatal(st)
		}
		st.Updated = at
		if !expiryCheckAt(st).IsZero() {
			t.Fatal("expired state read loop")
		}
	}
}
