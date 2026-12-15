package i18n

import (
	"fmt"

	"clatch-gateway/internal/client"
)

func (l Locale) ScoreLabel(r client.ScoreResult) string {
	switch r.Grade {
	case client.ScoreSafe:
		return l.Text("Safe", "安全")
	case client.ScoreWarning:
		return l.Text("Warning", "警告")
	case client.ScoreDanger:
		return l.Text("Danger", "危险")
	}
	if r.Unexpected || r.WrongCountry {
		return l.Text("Warning · unscored", "警告 · 未评分")
	}
	return l.Text("Unscored", "未评分")
}

func (l Locale) ScoreSummary(r client.ScoreResult) string {
	label := l.ScoreLabel(r)
	if r.Coverage == 0 {
		return label
	}
	if r.Coverage < 100 {
		label += l.Text(" (estimate)", "（参考）")
	}
	return r.ScoreText() + "   " + label
}

func (l Locale) ScoreCoverage(r client.ScoreResult) string {
	if r.Coverage == 0 {
		return ""
	}
	mode := l.Text("Basic score", "基础评分")
	if r.Coverage == 100 {
		mode = l.Text("Full score", "完整评分")
	}
	return mode + fmt.Sprintf(l.Text(" · Coverage %d%%", " · 数据覆盖率 %d%%"), r.Coverage)
}
