package system

import (
	"os"

	"golang.org/x/sys/windows"
)

// Windows cannot fsync the directory handle opened by os.Open. Request a
// write-through rename after the caller has flushed and closed the new file.
func replaceSyncedFile(temp, path string) error {
	from, err := windows.UTF16PtrFromString(temp)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "replace", Old: temp, New: path, Err: err}
	}
	return nil
}
