package linuxcli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"clatch-gateway/internal/desktopupdate"
)

type desktopFile struct {
	path string
	mode os.FileMode
	data []byte
}

// Match Makefile's Linux desktop tarball exactly. No archive name becomes
// a destination path. Never run install.sh or replace the managed gateway CLI.
func unpackDesktop(data []byte, tag string) ([]desktopFile, error) {
	root := "clatch-desktop-linux-" + runtime.GOARCH + "/"
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, desktopupdate.ErrIntegrity
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: 256 << 20}
	tr := tar.NewReader(limited)
	contents := make(map[string][]byte)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, desktopupdate.ErrIntegrity
		}
		if h.Typeflag == tar.TypeDir && h.Name == root {
			continue
		}
		name, ok := strings.CutPrefix(h.Name, root)
		if !ok || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 96<<20 || contents[name] != nil {
			return nil, desktopupdate.ErrIntegrity
		}
		switch name {
		case "clatch-desktop", "clatch-desktop-helper", "clatch-installer", "clatch-desktop.desktop", "clatch-desktop.png", "ARCH", "install.sh":
		default:
			return nil, desktopupdate.ErrIntegrity
		}
		contents[name], err = io.ReadAll(tr)
		if err != nil {
			return nil, desktopupdate.ErrIntegrity
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil || limited.N == 0 || len(contents) != 7 || string(contents["ARCH"]) != runtime.GOARCH+"\n" {
		return nil, desktopupdate.ErrIntegrity
	}
	files := []desktopFile{
		{path: installerPath, mode: 0755},
		{path: helperPath, mode: 0755},
		{path: "/usr/local/share/icons/hicolor/96x96/apps/clatch-desktop.png", mode: 0644},
		{path: "/usr/local/share/applications/clatch-desktop.desktop", mode: 0644},
		{path: "/usr/local/bin/clatch-desktop", mode: 0755},
	}
	for i, f := range files {
		name := filepath.Base(f.path)
		files[i].data = contents[name]
		if f.mode == 0755 {
			main, version := "clatch-gateway/apps/desktop", tag
			switch name {
			case "clatch-installer":
				// This is the separately built CLI with its own version contract.
				main, version = "clatch-gateway/cmd/clatch", ""
			case "clatch-desktop-helper":
				main = "clatch-gateway/cmd/clatch-desktop-helper"
			}
			if err := desktopupdate.CheckBinary(contents[name], main, version); err != nil {
				return nil, err
			}
		}
	}
	return files, nil
}
