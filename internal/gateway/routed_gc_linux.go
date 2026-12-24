//go:build linux

package gateway

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"clatch-gateway/internal/guard"
	"clatch-gateway/internal/policy"
)

const wanRoot = "/sys/fs/bpf"

type WANPinReport struct {
	DryRun   bool     `json:"dry_run"`
	Active   int      `json:"active"`
	Detached int      `json:"detached"`
	Eligible int      `json:"eligible"`
	Removed  int      `json:"removed"`
	Skipped  int      `json:"skipped"`
	Failed   int      `json:"failed"`
	Error    string   `json:"error,omitempty"`
	Pins     []WANPin `json:"pins,omitempty"`
}

type WANPin struct {
	Path string `json:"path"`
	guard.LinkInfo
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

func (r WANPinReport) Summary() string {
	if r.Error != "" {
		return "WAN pin scan failed: " + r.Error
	}
	return fmt.Sprintf("WAN pins: %d active, %d detached, %d eligible, %d removed, %d skipped, %d failed", r.Active, r.Detached, r.Eligible, r.Removed, r.Skipped, r.Failed)
}

func (r WANPinReport) Warning() string {
	if r.Error != "" || r.Skipped+r.Failed > 0 || r.Eligible > r.Removed {
		return r.Summary() + " (inspect with clatch guard gc --dry-run)"
	}
	return ""
}

// CollectRoutedPins uses the same lock as prepare, reload, resume and pause.
// Status and prepare already own this lock and use collectPinsLocked directly.
func CollectRoutedPins(path string, apply bool) (WANPinReport, error) {
	var r WANPinReport
	err := WithRoutedLock(func() error {
		cfg, err := policy.ReadRoutedConfig(path)
		if err != nil {
			return err
		}
		r = collectPinsLocked(cfg, apply)
		if r.Error != "" {
			return errors.New(r.Error)
		}
		if r.Failed != 0 {
			return fmt.Errorf("could not remove %d WAN pin sets", r.Failed)
		}
		return nil
	})
	return r, err
}

func collectPinsLocked(cfg policy.RoutedConfig, apply bool) WANPinReport {
	ifaces, err := net.Interfaces()
	if err != nil {
		return WANPinReport{DryRun: !apply, Error: err.Error()}
	}
	current := make(map[string]int)
	for _, i := range ifaces {
		current[i.Name] = i.Index
	}
	return scanWANPins(wanRoot, cfg.Uplinks, current, apply, guard.InspectWANPins, guard.UnpinDetachedWAN)
}

func wanPinDevice(name string) (string, int, bool) {
	tail, ok := strings.CutPrefix(name, "clatch-wan-")
	if !ok {
		tail, ok = strings.CutPrefix(name, "clatch-gc-")
	}
	sep := strings.LastIndexByte(tail, '-')
	if !ok || sep < 1 || !policy.ValidInterface(tail[:sep]) {
		return "", 0, false
	}
	raw := tail[sep+1:]
	idx, err := strconv.Atoi(raw)
	return tail[:sep], idx, err == nil && idx > 0 && idx <= 2147483647 && strconv.Itoa(idx) == raw
}

func scanWANPins(root string, uplinks []policy.Uplink, current map[string]int, apply bool,
	inspect func(string, guard.Settings) (guard.WANIdentity, error),
	remove func(string, guard.WANIdentity, guard.Settings) error) WANPinReport {
	r := WANPinReport{DryRun: !apply}
	files, err := os.ReadDir(root)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	managed := make(map[string]bool)
	for _, u := range uplinks {
		managed[u.Device] = true
	}
	// Count references across generations before considering any deletion.
	type candidate struct {
		pin WANPin
		id  guard.WANIdentity
	}
	var candidates []candidate
	links, progs, maps := map[uint32]int{}, map[uint32]int{}, map[uint32]int{}
	for _, file := range files {
		device, index, ok := wanPinDevice(file.Name())
		if !ok || !managed[device] {
			continue
		}
		pin := WANPin{Path: filepath.Join(root, file.Name())}
		id, err := inspect(pin.Path, wanSettings)
		pin.LinkInfo = id.LinkInfo
		if id.LinkID != 0 {
			links[uint32(id.LinkID)]++
			progs[uint32(id.ProgramID)]++
			for _, m := range id.Maps {
				maps[uint32(m)]++
			}
			if id.Ifindex == 0 {
				r.Detached++
			}
		}
		switch {
		case err != nil:
			pin.Action = "skip"
			pin.Reason = err.Error()
		case id.Ifindex != 0:
			pin.Action = "keep"
			r.Active++
		case current[device] == index:
			pin.Action = "skip"
			pin.Reason = "current interface path"
		}
		candidates = append(candidates, candidate{pin, id})
	}
	for _, c := range candidates {
		pin, id := c.pin, c.id
		if pin.Action == "" {
			shared := links[uint32(id.LinkID)] != 1 || progs[uint32(id.ProgramID)] != 1
			for _, m := range id.Maps {
				shared = shared || m == 0 || maps[uint32(m)] != 1
			}
			if shared {
				pin.Action = "skip"
				pin.Reason = "shared or unknown BPF identity"
			}
		}
		if pin.Action == "skip" {
			r.Skipped++
		}
		if pin.Action == "" {
			pin.Action = "would_remove"
			r.Eligible++
			if apply {
				now, err := inspect(pin.Path, wanSettings)
				if err == nil && now != id {
					err = errors.New("identity changed before removal")
				}
				if err == nil {
					err = remove(pin.Path, id, wanSettings)
				}
				if err != nil {
					pin.Action = "failed"
					pin.Reason = err.Error()
					r.Failed++
				} else {
					pin.Action = "removed"
					r.Removed++
				}
			}
		}
		r.Pins = append(r.Pins, pin)
	}
	return r
}
