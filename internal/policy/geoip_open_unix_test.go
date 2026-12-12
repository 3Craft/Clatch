//go:build unix

package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"clatch-gateway/internal/geoip"
	"golang.org/x/sys/unix"
)

func TestStagedGeoIPFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(target, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	path := geoip.StagePrefix + "v2fly-" + strconv.Itoa(os.Getpid())
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	if _, _, _, _, err := loadGeoIPDataset(t.Context(), GeoIPRefreshRequest{GeoIPPath: path}); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("expected a staged symlink to be rejected at open, got %v", err)
	}
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := unix.Mkfifo(pipe, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := loadGeoIPDataset(t.Context(), GeoIPRefreshRequest{GeoIPPath: pipe}); err == nil {
		t.Fatal("accepted a FIFO as a dataset")
	}
}
