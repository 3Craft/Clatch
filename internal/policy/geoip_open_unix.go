//go:build unix

package policy

import (
	"os"

	"clatch-gateway/internal/geoip"
	"golang.org/x/sys/unix"
)

func openGeoIPFile(path string) (*os.File, error) {
	// The desktop account controls the staged path through authorization.
	// Refuse symlinks at open time and never wait for a FIFO writer.
	flags := os.O_RDONLY | unix.O_NONBLOCK
	if geoip.StagedPreset(path) != "" {
		flags |= unix.O_NOFOLLOW
	}
	return os.OpenFile(path, flags, 0)
}
