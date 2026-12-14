package i18n

import "clatch-gateway/internal/client"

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
