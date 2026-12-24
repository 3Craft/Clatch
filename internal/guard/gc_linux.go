//go:build linux

package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// WANIdentity is comparable so the caller can detect changes between scan and unlink.
type WANIdentity struct {
	LinkInfo
	Maps [len(mapNames) + 1]ebpf.MapID
}

var wanPinOrder = [...]string{MapCounters, MapSettings, MapPolicySets, "program", "link"}

// InspectWANPins follows the link to its program and maps. This also works after
// interrupted collection, since the link (the last pin removed) owns the graph.
func InspectWANPins(dir string, settings Settings) (WANIdentity, error) {
	var result WANIdentity
	var fs unix.Statfs_t
	if err := unix.Statfs(filepath.Dir(dir), &fs); err != nil {
		return result, err
	}
	if uint32(fs.Type) != unix.BPF_FS_MAGIC {
		return result, errors.New("outside bpffs")
	}
	var parent unix.Stat_t
	if err := unix.Lstat(filepath.Dir(dir), &parent); err != nil {
		return result, err
	}
	if err := checkPinPath(dir, parent.Dev, true); err != nil {
		return result, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return result, err
	}
	pending := strings.HasPrefix(filepath.Base(dir), "clatch-gc-")
	if len(entries) == 0 || len(entries) > len(wanPinOrder) || !pending && len(entries) != len(wanPinOrder) {
		return result, errors.New("unexpected WAN pin count")
	}
	remaining := wanPinOrder[len(wanPinOrder)-len(entries):]
	for _, e := range entries {
		if !slices.Contains(remaining, e.Name()) {
			return result, fmt.Errorf("unexpected pin %q", e.Name())
		}
		if err := checkPinPath(filepath.Join(dir, e.Name()), parent.Dev, false); err != nil {
			return result, err
		}
	}
	l, err := link.LoadPinnedLink(filepath.Join(dir, "link"), nil)
	if err != nil {
		return result, err
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil {
		return result, err
	}
	tc := info.TCX()
	if tc == nil || uint32(tc.AttachType) != uint32(ebpf.AttachTCXEgress) || info.ID == 0 || info.Program == 0 {
		return result, errors.New("not a TCX egress link")
	}
	result.LinkInfo = LinkInfo{Ifindex: tc.Ifindex, LinkID: info.ID, ProgramID: info.Program}
	prog, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return result, err
	}
	defer prog.Close()
	p, err := prog.Info()
	if err != nil {
		return result, err
	}
	ids, ok := p.MapIDs()
	if p.Type != ebpf.SchedCLS || p.Name != wanProgram || !ok || len(ids) != len(mapNames) {
		return result, errors.New("unexpected WAN program or maps")
	}
	if slices.Contains(remaining, "program") {
		pinned, err := ebpf.LoadPinnedProgram(filepath.Join(dir, "program"), nil)
		if err != nil {
			return result, err
		}
		defer pinned.Close()
		id, err := programID(pinned)
		if err != nil || id != info.Program {
			return result, errors.New("WAN program pin mismatch")
		}
	}
	for _, id := range ids {
		if err := result.inspectWANMap(dir, id, remaining, settings); err != nil {
			return result, err
		}
	}
	// Different compiler versions may generate different tags. Always preserve
	// attached links. Require a known program before removing a detached link.
	if tc.Ifindex == 0 {
		spec, err := loadEmbeddedSpec()
		if err != nil {
			return result, err
		}
		if spec.Programs[wanProgram] == nil {
			return result, errors.New("missing embedded WAN program")
		}
		if err := spec.Programs[wanProgram].Compatible(p); err != nil {
			return result, err
		}
	}
	return result, nil
}

func checkPinPath(path string, dev uint64, dir bool) error {
	var s unix.Stat_t
	if err := unix.Lstat(path, &s); err != nil {
		return err
	}
	kind := s.Mode & unix.S_IFMT
	if s.Dev != dev || s.Uid != 0 || s.Mode&0022 != 0 || (dir && kind != unix.S_IFDIR) || (!dir && (kind != unix.S_IFREG || s.Nlink != 1)) {
		return fmt.Errorf("unsafe pin path %s", path)
	}
	return nil
}

func (w *WANIdentity) inspectWANMap(dir string, id ebpf.MapID, remaining []string, settings Settings) error {
	m, err := ebpf.NewMapFromID(id)
	if err != nil {
		return err
	}
	defer m.Close()
	props, err := m.Info()
	if err != nil {
		return err
	}
	i := slices.Index(mapNames[:], props.Name)
	if i < 0 || w.Maps[i] != 0 || !matchesMapABI(props, i, false) {
		return errors.New("unexpected WAN map ABI")
	}
	w.Maps[i] = id
	if slices.Contains(remaining, props.Name) {
		pinned, err := openMap(dir, props.Name)
		if err != nil {
			return err
		}
		defer pinned.Close()
		pinnedInfo, err := pinned.Info()
		if err != nil {
			return err
		}
		if got, ok := pinnedInfo.ID(); !ok || got != id {
			return fmt.Errorf("WAN map pin mismatch: %s", props.Name)
		}
	}
	switch props.Name {
	case MapSettings:
		var got Settings
		if err := m.Lookup(uint32(0), &got); err != nil {
			return err
		}
		if got != settings {
			return errors.New("unexpected WAN settings")
		}
	case MapPolicySets:
		var innerID ebpf.MapID
		if err := m.Lookup(uint32(0), &innerID); err != nil {
			return err
		}
		inner, err := ebpf.NewMapFromID(innerID)
		if err != nil {
			return err
		}
		defer inner.Close()
		if !matchesPolicyABI(inner) {
			return errors.New("unexpected WAN policy ABI")
		}
		w.Maps[len(mapNames)] = innerID
	}
	return nil
}

// UnpinDetachedWAN never calls Detach. Stage with no overwrite, then verify
// the moved identity again. Stop at the first failure for a safe later retry.
func UnpinDetachedWAN(dir string, expected WANIdentity, settings Settings) error {
	if expected.Ifindex != 0 || expected.LinkID == 0 {
		return errors.New("refusing to remove attached or unknown WAN link")
	}
	if !strings.HasPrefix(filepath.Base(dir), "clatch-wan-") && !strings.HasPrefix(filepath.Base(dir), "clatch-gc-") {
		return errors.New("unexpected WAN pin path")
	}
	if err := verifyDetachedWAN(dir, expected, settings); err != nil {
		return err
	}
	if tail, ok := strings.CutPrefix(filepath.Base(dir), "clatch-wan-"); ok {
		stage := filepath.Join(filepath.Dir(dir), "clatch-gc-"+tail)
		if err := unix.Renameat2(unix.AT_FDCWD, dir, unix.AT_FDCWD, stage, unix.RENAME_NOREPLACE); err != nil {
			return err
		}
		dir = stage
		if err := verifyDetachedWAN(dir, expected, settings); err != nil {
			return err
		}
	}
	return unlinkWANPins(dir)
}

func verifyDetachedWAN(dir string, expected WANIdentity, settings Settings) error {
	actual, err := InspectWANPins(dir, settings)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("WAN pins changed during collection")
	}
	return nil
}

func unlinkWANPins(dir string) error {
	for _, name := range wanPinOrder {
		if err := unix.Unlink(filepath.Join(dir, name)); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return unix.Rmdir(dir)
}
