package i18n

import (
	"fmt"
	"strings"

	"clatch-gateway/internal/client"
)

func (l Locale) removal(s client.State, prompt Prompt) Prompt {
	t := l.Text
	impact := s.Prompt.Impact
	if impact == nil || impact.Revoked > 0 {
		prompt.Body += t(" A proxy using removed addresses may disconnect.", "依赖被移除地址的代理可能断开。")
	}
	if impact == nil {
		if s.Windows() {
			prompt.Body += t("\nImpact unknown. Check the draft.", "\n无法预览影响，请检查草稿。")
		} else {
			prompt.Body += t("\nImpact unknown. Update local components and refresh the list.", "\n无法预览影响，请更新本机组件并刷新名单。")
		}
		return prompt
	}
	scope := t("Direct list snapshot, live rules not checked.", "仅按名单快照估算，未核验系统规则。")
	if s.Windows() {
		scope = t("Current draft, live rules not checked.", "仅按当前草稿估算，未核验系统规则。")
	}
	prompt.Body += "\n" + scope + "\n" + fmt.Sprintf(t("IPv4 addresses · %d removed, %d still covered", "%d 个 IPv4 地址将移出直连名单，%d 个仍在名单内。"), impact.Revoked, impact.Retained)

	// Show every synced IP. For large network edits, bound example rows
	// without truncating the counts or rendering thousands of labels.
	var lines []string
	if prompt.Details != "" {
		lines = append(lines, prompt.Details)
	}
	unfollow := s.Prompt.Action == client.UnfollowNode
	shown, omitted := 0, 0
	for _, entry := range impact.Entries {
		ip := strings.TrimSuffix(entry.Prefix, "/32")
		if unfollow && entry.Retained == 0 {
			lines = append(lines, ip+t("  Will be removed", "  将移出名单"))
			continue
		}
		for _, by := range entry.CoveredBy {
			if !unfollow && shown >= 8 {
				omitted++
				continue
			}
			shown++
			label := strings.TrimSuffix(by.Prefix, "/32")
			switch by.Source {
			case "static":
				label = t("Static ", "静态网段 ") + label
			case "geoip":
				label = "GeoIP " + label
				if unfollow {
					label = "GeoIP"
				}
			case "node":
				if unfollow {
					label = by.Domain
				} else {
					ip, label = label, by.Domain
				}
			case "loopback":
				label = t("Loopback ", "回环地址 ") + label
			}
			if unfollow || by.Source == "node" {
				lines = append(lines, fmt.Sprintf(t("%s  Covered by %s", "%s  仍在名单内（%s）"), ip, label))
			} else {
				lines = append(lines, fmt.Sprintf(t("Still covered by %s", "%s 仍提供直连授权"), label))
			}
		}
	}
	if omitted > 0 {
		lines = append(lines, fmt.Sprintf(t("Plus %d other matches", "另有 %d 处覆盖"), omitted))
	}
	prompt.Details = strings.Join(lines, "\n")
	return prompt
}
