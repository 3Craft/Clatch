//go:build windows && (amd64 || arm64)

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"clatch-gateway/internal/system"
	"clatch-gateway/internal/winguard"
	"golang.org/x/sys/windows"
)

const guardTimeout = 30 * time.Second

func configPath() (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "Clatch", "windows.json"), nil
}

// An adjacent CLI configuration is a first-run import. Edits always go to
// the user's own settings, even when the executable is in Program Files.
func loadEntries() (string, string, error) {
	path, err := configPath()
	if err != nil {
		return "", "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return "", path, err
	}
	return loadFrom(path, filepath.Join(filepath.Dir(exe), "windows.json"))
}

func loadFrom(saved, adjacent string) (string, string, error) {
	for _, path := range []string{saved, adjacent} {
		cfg, err := winguard.ReadConfig(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", path, err
		}
		if _, err := winguard.Plan(cfg); err != nil {
			return "", path, err
		}
		return strings.Join(cfg.DirectCIDRs, "\r\n"), path, nil
	}
	return "", saved, nil
}

func parseEntries(text string) winguard.Config {
	cidrs := []string{}
	for line := range strings.SplitSeq(text, "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		if ip, err := netip.ParseAddr(entry); err == nil && ip.Is4() {
			entry = netip.PrefixFrom(ip, 32).String()
		}
		cidrs = append(cidrs, entry)
	}
	return winguard.Config{DirectCIDRs: cidrs}
}

func previewEntries(text string) (winguard.Report, error) {
	return winguard.Plan(parseEntries(text))
}

func saveEntries(text string) error {
	cfg := parseEntries(text)
	if _, err := winguard.Plan(cfg); err != nil {
		return err
	}
	path, err := configPath()
	if err != nil {
		return err
	}
	return saveConfig(path, cfg)
}

func saveConfig(path string, cfg winguard.Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return system.WriteJSONAtomic(path, cfg, 0600)
}

func applyEntries(text string) (winguard.Report, error) {
	// Persist the approved draft before touching WFP. If apply fails, verify
	// still checks the live filters, independently of the saved draft.
	if err := saveEntries(text); err != nil {
		return winguard.Report{}, fmt.Errorf("save windows.json: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	return winguard.Apply(ctx, parseEntries(text))
}

func verifyEntries(text string) (winguard.Report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	report, err := winguard.Verify(ctx, parseEntries(text))
	if errors.Is(err, winguard.ErrNotInstalled) {
		return report, nil
	}
	return report, err
}

// Recovery must work even if the config is missing, invalid, or unsaved.
func removeGuard() (winguard.Report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), guardTimeout)
	defer cancel()
	return winguard.Remove(ctx)
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func restartElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	// No operation or arguments are forwarded. The new process opens in
	// inspection mode and asks for confirmation against its visible settings.
	return windows.ShellExecute(0, verb, path, nil, nil, windows.SW_SHOWNORMAL)
}
