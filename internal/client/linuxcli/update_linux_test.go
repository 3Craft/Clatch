package linuxcli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReplaceDesktopAllOrRollback(t *testing.T) {
	for _, fail := range []int{-1, 0, 1, 2} {
		dir := t.TempDir()
		files := []desktopFile{
			{filepath.Join(dir, "clatch-installer"), 0755, []byte("new installer")},
			{filepath.Join(dir, "clatch-desktop-helper"), 0755, []byte("new helper")},
			{filepath.Join(dir, "clatch-desktop"), 0755, []byte("new desktop")},
		}
		for _, f := range files {
			if err := os.WriteFile(f.path, []byte("old "+filepath.Base(f.path)), 0700); err != nil {
				t.Fatal(err)
			}
		}
		swap := func(a, b string) error {
			if fail >= 0 && b == files[fail].path {
				return os.ErrPermission
			}
			return exchange(a, b)
		}
		if err := replaceDesktop(files, swap); (err == nil) != (fail < 0) {
			t.Fatalf("stage %d: %v", fail, err)
		}
		for _, f := range files {
			want := f.data
			if fail >= 0 {
				want = []byte("old " + filepath.Base(f.path))
			}
			if b, err := os.ReadFile(f.path); err != nil || !bytes.Equal(b, want) {
				t.Fatalf("%s: %s %v", f.path, b, err)
			}
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != len(files) {
			t.Fatal(entries, err)
		}
	}
}

func TestRejectUntrustedTarMembers(t *testing.T) {
	base := "clatch-desktop-linux-" + runtime.GOARCH + "/"
	for _, h := range []tar.Header{
		{Name: base + "../clatch-installer"},
		{Name: base + "unexpected"},
		{Name: base + "clatch-desktop", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"},
		{Name: "/usr/local/bin/clatch-desktop"},
	} {
		var out bytes.Buffer
		gz := gzip.NewWriter(&out)
		tw := tar.NewWriter(gz)
		if h.Typeflag == 0 {
			h.Size = 1
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size == 1 {
			if _, err := tw.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(tw.Close(), gz.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := unpackDesktop(out.Bytes(), "ci"); err == nil {
			t.Fatal("accepted", h.Name)
		}
	}
}

func TestPackagedLinuxDesktop(t *testing.T) {
	path := os.Getenv("CLATCH_TEST_LINUX_DESKTOP")
	if path == "" {
		t.Skip("requires make linux-desktop")
	}
	pkg, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	files, err := unpackDesktop(pkg, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 5 || files[4].path != "/usr/local/bin/clatch-desktop" {
		t.Fatal("incorrect file set")
	}
	for _, f := range files {
		if len(f.data) == 0 || f.path == cliPath || filepath.Base(f.path) == "install.sh" {
			t.Fatal(f.path)
		}
	}
}
