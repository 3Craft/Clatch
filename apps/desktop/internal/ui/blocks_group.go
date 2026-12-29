package ui

import (
	"net/netip"
	"slices"
	"strings"

	"clatch-gateway/apps/desktop/internal/i18n"
	"clatch-gateway/internal/client"
)

// Raw rows use the event ID. A group keeps its selection when a new attempt
// arrives or its oldest member leaves the window. Only the source port, time
// and packet length may differ within a group.
type blockKey struct {
	id                             uint64
	source                         netip.Addr
	target                         netip.AddrPort
	protocol, iface, rule, process string
	pid                            int
	ruleNumber                     uint32
	filterID                       uint64
}

func groupKey(b client.Block) blockKey {
	return blockKey{
		source: b.Source.Addr(), target: b.Target, protocol: b.Protocol, iface: b.Interface,
		rule: b.Rule, ruleNumber: b.RuleNumber, filterID: b.FilterID, process: b.Process, pid: b.PID,
	}
}

type blockItem struct {
	client.BlockRow
	count int // Zero for raw events, otherwise the number of matching events.
}

func (item blockItem) key() blockKey {
	if item.count > 0 {
		return groupKey(item.Block)
	}
	return blockKey{id: item.ID}
}

// Search individual events before grouping, including fields such as the source
// port that may only occur on older attempts. Never retain a second history.
func blockItems(l i18n.Locale, rows []client.BlockRow, query string, grouped bool, only blockKey) []blockItem {
	query = strings.ToLower(strings.TrimSpace(query))
	items := make([]blockItem, 0, len(rows))
	index := make(map[blockKey]int)
	for _, row := range rows {
		if only != (blockKey{}) && only != groupKey(row.Block) {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(blockDescription(l, row.Block)), query) &&
			!strings.Contains(strings.ToLower(groupReason(l, row.Rule)), query) {
			continue
		}
		if !grouped {
			items = append(items, blockItem{BlockRow: row})
			continue
		}
		key := groupKey(row.Block)
		if i, ok := index[key]; ok {
			items[i].count++
			if row.At.After(items[i].At) {
				items[i].BlockRow = row
			}
		} else {
			index[key] = len(items)
			items = append(items, blockItem{BlockRow: row, count: 1})
		}
	}
	if grouped {
		// WFP notifications may arrive out of timestamp order.
		slices.SortStableFunc(items, func(a, b blockItem) int { return b.At.Compare(a.At) })
	}
	return items
}
