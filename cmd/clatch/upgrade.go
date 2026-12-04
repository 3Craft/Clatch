package main

import (
	"context"
	"fmt"
	"strings"

	"clatch-gateway/internal/deploy"
)

func runUpgrade(args []string) (any, error) {
	var options inspectionOptions
	var backupDir, fromFile, toVersion, repo, proxyURL string
	var checkOnly, force, skipVerify bool

	flags := options.flags("upgrade")
	flags.BoolVar(&checkOnly, "check", false, "check latest release without downloading or modifying binary")
	flags.StringVar(&toVersion, "to", "", "target release version tag (default latest)")
	flags.StringVar(&fromFile, "from", "", "local binary file path for offline upgrade")
	flags.StringVar(&repo, "repo", "", "GitHub repository owner/name (default "+deploy.DefaultUpgradeRepo+")")
	flags.StringVar(&proxyURL, "proxy", "", "HTTP/HTTPS/SOCKS5 proxy URL for downloading releases")
	flags.StringVar(&backupDir, "backup", "", "backup directory for previous binary")
	flags.BoolVar(&force, "force", false, "re-apply even when version already matches")
	flags.BoolVar(&skipVerify, "skip-verify", false, "skip live guard verification after replacing binary")

	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolve(flags, ""); err != nil {
		return nil, err
	}

	result, err := deploy.Upgrade(context.Background(), deploy.UpgradeOptions{
		CurrentVersion: version,
		ConfigPath:     options.config,
		ConfigExplicit: options.explicit,
		FromFile:       fromFile,
		ToVersion:      toVersion,
		Repo:           repo,
		ProxyURL:       proxyURL,
		BackupDir:      backupDir,
		CheckOnly:      checkOnly,
		Force:          force,
		SkipVerify:     skipVerify,
	})
	if err != nil {
		return nil, err
	}

	res := inspection{value: result}
	if !options.json {
		res.text = formatUpgradeResult(result)
	}
	return res, nil
}

func formatUpgradeResult(r deploy.UpgradeResult) string {
	var out strings.Builder
	switch r.State {
	case "check":
		if r.UpdateAvailable {
			fmt.Fprintf(&out, "Update available: %s -> %s\n", fallbackVer(r.CurrentVersion), r.TargetVersion)
		} else {
			fmt.Fprintf(&out, "Clatch is up to date (%s)\n", r.TargetVersion)
		}
		if r.BinaryPath != "" {
			fmt.Fprintf(&out, "Binary         %s\n", r.BinaryPath)
		}
		if r.AssetName != "" {
			fmt.Fprintf(&out, "Asset          %s (%s)\n", r.AssetName, formatBytes(r.AssetSize))
		}
		if r.ReleaseURL != "" {
			fmt.Fprintf(&out, "Release        %s\n", r.ReleaseURL)
		}
		if r.UpdateAvailable {
			fmt.Fprintf(&out, "Next step      clatch upgrade --to %s\n", r.TargetVersion)
		}
	case "unchanged":
		ver := r.TargetVersion
		if ver == "" {
			ver = fallbackVer(r.CurrentVersion)
		}
		fmt.Fprintf(&out, "Clatch binary is already up to date (%s)\n", ver)
		if r.BinaryPath != "" {
			fmt.Fprintf(&out, "Binary         %s\n", r.BinaryPath)
		}
		if len(r.NewSHA256) >= 12 {
			fmt.Fprintf(&out, "SHA-256        %s\n", r.NewSHA256[:12])
		}
	default:
		if r.GuardVerified {
			fmt.Fprintln(&out, "Clatch upgraded and guard verified")
		} else {
			fmt.Fprintln(&out, "Clatch upgraded and verified")
		}
		if r.TargetVersion != "" {
			fmt.Fprintf(&out, "Version        %s -> %s\n", fallbackVer(r.CurrentVersion), r.TargetVersion)
		}
		if r.Source != "" {
			fmt.Fprintf(&out, "Source         %s\n", r.Source)
		}
		if r.BinaryPath != "" {
			fmt.Fprintf(&out, "Binary         %s\n", r.BinaryPath)
		}
		if r.BackupPath != "" {
			fmt.Fprintf(&out, "Backup         %s\n", r.BackupPath)
		}
		if len(r.OldSHA256) >= 12 {
			fmt.Fprintf(&out, "Old SHA-256    %s\n", r.OldSHA256[:12])
		}
		if len(r.NewSHA256) >= 12 {
			fmt.Fprintf(&out, "New SHA-256    %s\n", r.NewSHA256[:12])
		}
	}
	return out.String()
}

func fallbackVer(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

func formatBytes(n int64) string {
	if n <= 0 {
		return "unknown size"
	}
	const mib = 1024 * 1024
	if n >= mib {
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	}
	return fmt.Sprintf("%.1f KiB", float64(n)/1024.0)
}
