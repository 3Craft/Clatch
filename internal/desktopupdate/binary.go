package desktopupdate

import (
	"bytes"
	"debug/buildinfo"
	"runtime"
)

// CheckBinary rejects packaging mistakes without executing a downloaded
// program. The hash check against GitHub is still required.
func CheckBinary(data []byte, path, version string) error {
	if version != "" && !bytes.Contains(data, []byte(stampPrefix+version+"]")) {
		return ErrIntegrity
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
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
