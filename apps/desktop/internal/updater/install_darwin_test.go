package updater

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"clatch-gateway/internal/desktopupdate"
)

func TestArchiveBoundaries(t *testing.T) {
	exe := "Clatch.app/Contents/MacOS/Clatch"
	for _, tc := range []struct {
		name string
		mode os.FileMode
		ok   bool
	}{
		{"Clatch.app/Contents/Info.plist", 0644, true},
		{"Clatch.app/../other", 0644, false},
		{"Clatch.app/Contents/link", os.ModeSymlink | 0777, false},
		{"Other.app/Contents/Info.plist", 0644, false},
		{exe, 0755, false},
	} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		if _, err := z.Create(exe); err != nil {
			t.Fatal(err)
		}
		h := &zip.FileHeader{Name: tc.name}
		h.SetMode(tc.mode)
		if _, err := z.CreateHeader(h); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := checkArchive(buf.Bytes()); (err == nil) != tc.ok {
			t.Error(tc, err)
		}
	}
}

// Exercise the actual signed bundles produced by make. Always copy the
// fixture to an isolated temporary directory and never launch it.
func TestPackagedMacUpdate(t *testing.T) {
	oldApp, archive := os.Getenv("CLATCH_TEST_OLD_APP"), os.Getenv("CLATCH_TEST_UPDATE_ZIP")
	if oldApp == "" || archive == "" {
		t.Skip("requires two packaged versions")
	}
	current, target := os.Getenv("CLATCH_TEST_CURRENT"), os.Getenv("CLATCH_TEST_TARGET")
	if !(desktopupdate.Release{Tag: target}).NewerThan(current) {
		t.Fatal("invalid fixture versions")
	}
	original := desktopupdate.Version
	desktopupdate.Version = current
	defer func() { desktopupdate.Version = original }()
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	app := filepath.Join(dir, "Clatch Test.app")
	exe := filepath.Join(app, "Contents/MacOS/Clatch")
	if out, err := macTool(t.Context(), "/usr/bin/ditto", oldApp, app); err != nil {
		t.Fatal(err, string(out))
	}
	if _, err := verifyApp(t.Context(), app, current); err != nil {
		t.Fatal("current bundle", err)
	}
	r := desktopupdate.Release{Tag: target, Package: desktopupdate.Asset{Name: filepath.Base(archive)}}
	wrong := r
	wrong.Tag = "v999.999.999"
	if err := install(exe, wrong, data); !errors.Is(err, desktopupdate.ErrIntegrity) {
		t.Fatal("wrong version", err)
	}
	if _, err := verifyApp(t.Context(), app, current); err != nil {
		t.Fatal("lost current bundle after verification failure", err)
	}
	if err := install(exe, r, data); err != nil {
		t.Fatal("install", err)
	}
	if _, err := verifyApp(t.Context(), app, target); err != nil {
		t.Fatal("new bundle", err)
	}
	backups, err := filepath.Glob(filepath.Join(dir, ".clatch-previous-*", "Clatch.app"))
	if err != nil || len(backups) != 1 {
		t.Fatal("backup", backups, err)
	}
	if _, err := verifyApp(t.Context(), backups[0], current); err != nil {
		t.Fatal("backup bundle", err)
	}
}
