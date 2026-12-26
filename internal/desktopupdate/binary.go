package desktopupdate

import (
	"debug/buildinfo"
	"io"
	"runtime"
)

// CheckBinary rejects packaging mistakes without executing a downloaded
// program. The hash check against GitHub is still required.
func CheckBinary(r io.ReaderAt, path string) error {
	info, err := buildinfo.Read(r)
	if err != nil || info.Path != path {
		return ErrIntegrity
	}
	var platform, arch string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "GOOS":
			platform = setting.Value
		case "GOARCH":
			arch = setting.Value
		}
	}
	if platform != runtime.GOOS || arch != runtime.GOARCH {
		return ErrIntegrity
	}
	return nil
}
