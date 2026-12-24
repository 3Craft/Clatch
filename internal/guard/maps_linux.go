//go:build linux

package guard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/cilium/ebpf"
)

// ReadSettings reads only the 12-byte frozen guard settings map in a single syscall.
func ReadSettings(dir string) (Settings, error) {
	return readSettings(dir, false)
}

func readSettings(dir string, legacy bool) (Settings, error) {
	config, err := openMap(dir, MapSettings)
	if err != nil {
		return Settings{}, err
	}
	defer config.Close()
	size := config.ValueSize()
	if size != SettingsSize && !(legacy && size == LegacySettingsSize) {
		return Settings{}, fmt.Errorf("unexpected settings size %d", size)
	}
	raw, err := config.LookupBytes(uint32(0))
	if err != nil {
		return Settings{}, err
	}
	if uint32(len(raw)) != size {
		return Settings{}, errors.New("missing guard settings")
	}
	settings := Settings{
		DiagnosticUID: binary.NativeEndian.Uint32(raw),
		PublicIPv6:    binary.NativeEndian.Uint32(raw[4:]),
	}
	if size == SettingsSize {
		settings.TrustedTUNIfindex = binary.NativeEndian.Uint32(raw[8:])
	}
	return settings, nil
}

func matchesPolicyABI(inner *ebpf.Map) bool {
	return inner.Type() == ebpf.LPMTrie && inner.KeySize() == PrefixKeySize &&
		inner.ValueSize() == MapValueSize && inner.MaxEntries() == maxEntries
}

func readPolicy(dir string, legacy bool) (Settings, ebpf.MapID, Policy, error) {
	settings, err := readSettings(dir, legacy)
	if err != nil {
		return Settings{}, 0, nil, err
	}
	outer, err := openMap(dir, MapPolicySets)
	if err != nil {
		return Settings{}, 0, nil, err
	}
	defer outer.Close()

	var id ebpf.MapID
	if err := outer.Lookup(uint32(0), &id); err != nil {
		return Settings{}, 0, nil, err
	}
	inner, err := ebpf.NewMapFromID(id)
	if err != nil {
		return Settings{}, 0, nil, err
	}
	defer inner.Close()
	if !matchesPolicyABI(inner) {
		return Settings{}, 0, nil, errors.New("active policy map has an incompatible ABI")
	}

	entries, err := readLPMTrie(inner)
	if err != nil {
		return Settings{}, 0, nil, err
	}
	if err := entries.validate(); err != nil {
		return Settings{}, 0, nil, fmt.Errorf("invalid active policy: %w", err)
	}
	return settings, id, entries, nil
}

func readLPMTrie(inner *ebpf.Map) (Policy, error) {
	const batchSize = 1024
	keys := make([]Key, batchSize)
	vals := make([]uint32, batchSize)
	var cursor ebpf.MapBatchCursor
	entries := make(Policy, 256)
	for {
		n, err := inner.BatchLookup(&cursor, keys, vals, nil)
		for i := range n {
			entries[keys[i]] = vals[i]
		}
		if err == nil {
			continue
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return entries, nil
		}
		if errors.Is(err, ebpf.ErrNotSupported) {
			break
		}
		return nil, err
	}
	// Fallback for kernels lacking LPMTrie batch lookup.
	entries = make(Policy, 256)
	it := inner.Iterate()
	var key Key
	var value uint32
	for it.Next(&key, &value) {
		entries[key] = value
	}
	return entries, it.Err()
}

func Dump(dir string) (ActivePolicy, error) {
	settings, id, policy, err := readPolicy(dir, false)
	if err != nil {
		return ActivePolicy{}, err
	}
	type dumpRow struct {
		family uint32
		cidr   string
		flags  uint32
	}
	typed := make([]dumpRow, 0, len(policy))
	for key, flags := range policy {
		prefix, err := key.Prefix()
		if err != nil {
			return ActivePolicy{}, err
		}
		typed = append(typed, dumpRow{key.Family, prefix.String(), flags})
	}
	slices.SortFunc(typed, func(a, b dumpRow) int {
		if a.family != b.family {
			if a.family < b.family {
				return -1
			}
			return 1
		}
		if a.cidr < b.cidr {
			return -1
		}
		if a.cidr > b.cidr {
			return 1
		}
		return 0
	})
	rows := make([][3]any, len(typed))
	for i, r := range typed {
		rows[i] = [3]any{r.family, r.cidr, r.flags}
	}
	return ActivePolicy{Settings: settings, MapID: id, Entries: rows}, nil
}

func ReadActivePolicy(dir string) (Policy, error) {
	_, _, entries, err := readPolicy(dir, false)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func UpdatePolicy(dir string, policy Policy) error {
	outer, err := openMap(dir, MapPolicySets)
	if err != nil {
		return err
	}
	defer outer.Close()
	if outer.Type() != ebpf.ArrayOfMaps || outer.KeySize() != MapKeySize ||
		outer.ValueSize() != MapValueSize || outer.MaxEntries() != 1 {
		return errors.New("invalid policy map selector")
	}
	fresh, err := newPolicy(policy)
	if err != nil {
		return err
	}
	defer fresh.Close()
	return outer.Update(uint32(0), fresh, ebpf.UpdateAny)
}

func Stats(dir string) (map[string]uint64, error) {
	counter, err := openMap(dir, MapCounters)
	if err != nil {
		return nil, err
	}
	defer counter.Close()
	if counter.Type() != ebpf.PerCPUArray || counter.KeySize() != MapKeySize ||
		counter.ValueSize() != CounterValueSize || counter.MaxEntries() != uint32(len(counterNames)) {
		return nil, errors.New("invalid guard counters map")
	}
	totals := make(map[string]uint64, len(counterNames))
	var values []uint64
	for i, name := range counterNames {
		if err := counter.Lookup(uint32(i), &values); err != nil {
			return nil, err
		}
		var total uint64
		for _, value := range values {
			total += value
		}
		totals[name] = total
	}
	return totals, nil
}

// CheckPolicy compares the active kernel trie and frozen settings with approved values.
func CheckPolicy(dir string, expected Policy, settings Settings) (ebpf.MapID, error) {
	active, id, current, err := readPolicy(dir, settings.TrustedTUNIfindex == 0)
	if err != nil {
		return 0, err
	}
	if active != settings || !maps.Equal(current, expected) {
		return 0, errors.New("active TCX policy or settings differ from the approved configuration")
	}
	return id, nil
}
