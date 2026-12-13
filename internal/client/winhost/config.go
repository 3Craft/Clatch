// Package winhost connects the desktop client to the Windows host guard.
// Configuration and planning also work offline on non-Windows build hosts.
package winhost

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/system"
	"clatch-gateway/internal/winguard"
)

// The portable configuration is an import source only. A broken saved file
// must be reported to the user, never silently replaced by the import.
func loadFrom(saved, adjacent string) (client.WindowsDraft, string, error) {
	for _, path := range []string{saved, adjacent} {
		cfg, err := winguard.ReadConfig(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return client.WindowsDraft{}, path, err
		}
		if _, err := winguard.Plan(cfg); err != nil {
			return client.WindowsDraft{}, path, err
		}
		return client.WindowsDraft{Text: strings.Join(cfg.DirectCIDRs, "\r\n"), GeoIPCN: cfg.GeoIPCN, ExcludedInterface: cfg.ExcludedInterface}, path, nil
	}
	return client.WindowsDraft{}, saved, nil
}

// ParseEntries accepts one IPv4 host or prefix per line. Preserve explicit
// rows (even duplicates) for editing. Only winguard.Plan computes effective
// destinations, including its implicit loopback allowance.
func ParseEntries(text string) winguard.Config {
	cidrs := []string{}
	for line := range strings.SplitSeq(text, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		if prefix, err := client.CanonicalIPv4(entry); err == nil {
			entry = prefix
		}
		// Keep malformed rows so winguard can reject the whole draft.
		cidrs = append(cidrs, entry)
	}
	return winguard.Config{DirectCIDRs: cidrs}
}

func draftConfig(d client.WindowsDraft) winguard.Config {
	cfg := ParseEntries(d.Text)
	cfg.GeoIPCN = d.GeoIPCN
	cfg.ExcludedInterface = d.ExcludedInterface
	return cfg
}

func PreviewEntries(d client.WindowsDraft) (winguard.Report, error) {
	return winguard.Plan(draftConfig(d))
}

func saveConfig(path string, cfg winguard.Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return system.WriteJSONAtomic(path, cfg, 0600)
}

func preferences(language, rawMinutes string, chinese bool) client.Preferences {
	if !client.ValidLanguage(language) {
		language = "system"
	}
	minutes, err := client.Minutes(rawMinutes)
	if err != nil {
		minutes = 15
	}
	return client.Preferences{Language: language, Minutes: minutes, Chinese: chinese}
}
