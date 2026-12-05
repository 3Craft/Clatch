//go:build linux

package system

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// BootID returns the current Linux kernel boot UUID from /proc/sys/kernel/random/boot_id.
func BootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// TimerDeadline reads the next scheduled activation of an existing systemd timer.
func TimerDeadline(unit string) (*time.Time, error) {
	raw, err := Command("", "systemctl", "list-timers", "--all", "--output=json", "--no-pager", unit)
	if err != nil {
		return nil, err
	}
	var timers []struct {
		Unit string `json:"unit"`
		Next uint64 `json:"next"`
	}
	if err := json.Unmarshal(raw, &timers); err != nil {
		return nil, fmt.Errorf("read timer %s: %w", unit, err)
	}
	for _, timer := range timers {
		if timer.Unit == unit && timer.Next > 0 && timer.Next <= uint64(1<<63-1) {
			deadline := time.UnixMicro(int64(timer.Next)).UTC()
			return &deadline, nil
		}
	}
	return nil, nil
}

func MountBPF() error {
	const mount = "/sys/fs/bpf"
	var stats unix.Statfs_t
	if err := unix.Statfs(mount, &stats); err != nil {
		return err
	}
	if uint32(stats.Type) == unix.BPF_FS_MAGIC {
		return nil
	}
	return unix.Mount("bpf", mount, "bpf", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=700")
}
