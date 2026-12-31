package deploy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"clatch-gateway/internal/system"
)

const (
	// DefaultUpgradeRepo is the GitHub repository hosting official Clatch releases.
	DefaultUpgradeRepo = "3Craft/Clatch"

	defaultGitHubAPIBase  = "https://api.github.com"
	maxUpgradeBinaryBytes = 128 << 20 // 128 MiB
	maxChecksumsBytes     = 1 << 20   // 1 MiB
	diskHeadroomBytes     = 2 << 20   // 2 MiB safety margin
)

// UpgradeOptions controls `clatch upgrade`.
type UpgradeOptions struct {
	CurrentVersion string
	ConfigPath     string
	ConfigExplicit bool
	TargetPath     string // optional override; defaults to current executable or installed system binary
	FromFile       string // local binary file path for offline upgrade
	ToVersion      string // target release tag (e.g. "v0.1.2"); empty means latest
	Repo           string // GitHub owner/repo; defaults to DefaultUpgradeRepo
	APIBaseURL     string // override GitHub API base URL (used in tests)
	ProxyURL       string // optional explicit HTTP/HTTPS/SOCKS5 proxy URL
	BackupDir      string // optional backup directory for previous binary
	CheckOnly      bool   // inspect latest release without downloading or modifying disk
	Force          bool   // re-apply even when version tag already matches
	SkipVerify     bool   // skip live guard verification (still runs binary smoke test)
}

// UpgradeResult reports the outcome of `clatch upgrade`.
type UpgradeResult struct {
	State           string `json:"state"` // check, unchanged, upgraded, rolled_back
	Source          string `json:"source,omitempty"`
	CurrentVersion  string `json:"current_version,omitempty"`
	TargetVersion   string `json:"target_version,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	AssetSize       int64  `json:"asset_size,omitempty"`
	UpdateAvailable bool   `json:"update_available,omitempty"`
	Unchanged       bool   `json:"unchanged,omitempty"`
	BinaryPath      string `json:"binary_path,omitempty"`
	BackupPath      string `json:"backup_path,omitempty"`
	OldSHA256       string `json:"old_sha256,omitempty"`
	NewSHA256       string `json:"new_sha256,omitempty"`
	GuardVerified   bool   `json:"guard_verified"`
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Upgrade checks for or performs an atomic, verified Clatch binary upgrade.
// Supports online upgrades from GitHub Releases (with mandatory SHA256SUMS verification),
// local file upgrades via FromFile, and legacy self-replace invocations from a temporary binary.
func Upgrade(ctx context.Context, opts UpgradeOptions) (UpgradeResult, error) {
	// Windows locks running executables. Only advertise a replacement after
	// checking the release; the user installs it once Clatch has exited.
	if runtime.GOOS == "windows" && !opts.CheckOnly {
		return UpgradeResult{}, fmt.Errorf("Windows upgrades require a manual replacement: use clatch upgrade --check, verify the release executable against SHA256SUMS, then close Clatch and replace the .exe")
	}
	if opts.Repo == "" {
		if envRepo := strings.TrimSpace(os.Getenv("CLATCH_UPGRADE_REPO")); envRepo != "" {
			opts.Repo = envRepo
		} else {
			opts.Repo = DefaultUpgradeRepo
		}
	}
	if opts.APIBaseURL == "" {
		opts.APIBaseURL = defaultGitHubAPIBase
	}

	targetPath, selfReplace, err := resolveUpgradeTarget(opts)
	if err != nil {
		return UpgradeResult{}, err
	}

	// Offline/local upgrade path (either explicit --from or legacy `/tmp/clatch-new upgrade`).
	if opts.FromFile != "" || selfReplace {
		if opts.CheckOnly {
			return UpgradeResult{}, fmt.Errorf("--check cannot be combined with a local binary upgrade")
		}
		srcPath := opts.FromFile
		if srcPath == "" {
			exe, exeErr := currentExecutablePath()
			if exeErr != nil {
				return UpgradeResult{}, exeErr
			}
			srcPath = exe
		}
		return upgradeFromLocalFile(opts, targetPath, srcPath)
	}

	// Online GitHub Releases upgrade or --check.
	client, err := newUpgradeHTTPClient(opts.ProxyURL)
	if err != nil {
		return UpgradeResult{}, err
	}
	release, err := fetchGitHubRelease(ctx, client, opts.APIBaseURL, opts.Repo, opts.ToVersion, opts.CurrentVersion)
	if err != nil {
		return UpgradeResult{}, wrapUpgradeNetworkError(err, opts.ProxyURL)
	}

	assetName := releaseAssetName(runtime.GOOS, runtime.GOARCH)
	binAsset, ok := findAsset(release.Assets, assetName)
	if !ok {
		return UpgradeResult{}, fmt.Errorf("release %s does not include asset %s", release.TagName, assetName)
	}
	sumsAsset, ok := findAsset(release.Assets, "SHA256SUMS")
	if !ok {
		return UpgradeResult{}, fmt.Errorf("release %s is missing SHA256SUMS required for integrity verification", release.TagName)
	}

	updateAvailable := opts.CurrentVersion == "" || opts.CurrentVersion != release.TagName
	res := UpgradeResult{
		Source:          "github:" + opts.Repo,
		CurrentVersion:  opts.CurrentVersion,
		TargetVersion:   release.TagName,
		ReleaseURL:      release.HTMLURL,
		AssetName:       binAsset.Name,
		AssetSize:       binAsset.Size,
		UpdateAvailable: updateAvailable,
		BinaryPath:      targetPath,
	}

	if opts.CheckOnly {
		res.State = "check"
		if !updateAvailable {
			res.Unchanged = true
		}
		return res, nil
	}

	if !updateAvailable && !opts.Force && opts.ToVersion == "" {
		res.State = "unchanged"
		res.Unchanged = true
		if currentBytes, readErr := os.ReadFile(targetPath); readErr == nil {
			sha := sha256Hex(currentBytes)
			res.OldSHA256 = sha
			res.NewSHA256 = sha
		}
		return res, nil
	}

	sumsData, err := downloadBytes(ctx, client, sumsAsset.BrowserDownloadURL, maxChecksumsBytes, opts.CurrentVersion)
	if err != nil {
		return res, wrapUpgradeNetworkError(fmt.Errorf("download SHA256SUMS: %w", err), opts.ProxyURL)
	}
	expectedSHA, err := parseSHA256Sums(sumsData, assetName)
	if err != nil {
		return res, err
	}

	// Quick short-circuit before downloading the full binary if target already has the exact SHA-256.
	if currentBytes, readErr := os.ReadFile(targetPath); readErr == nil {
		oldSHA := sha256Hex(currentBytes)
		res.OldSHA256 = oldSHA
		if oldSHA == expectedSHA && !opts.Force {
			res.NewSHA256 = expectedSHA
			res.State = "unchanged"
			res.Unchanged = true
			return res, nil
		}
	}

	newBytes, err := downloadBytes(ctx, client, binAsset.BrowserDownloadURL, maxUpgradeBinaryBytes, opts.CurrentVersion)
	if err != nil {
		return res, wrapUpgradeNetworkError(fmt.Errorf("download %s: %w", assetName, err), opts.ProxyURL)
	}
	actualSHA := sha256Hex(newBytes)
	if actualSHA != expectedSHA {
		return res, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", assetName, expectedSHA, actualSHA)
	}

	res.NewSHA256 = actualSHA
	return applyUpgradedBinary(opts, targetPath, newBytes, res)
}

func upgradeFromLocalFile(opts UpgradeOptions, targetPath, srcPath string) (UpgradeResult, error) {
	newBytes, err := os.ReadFile(srcPath)
	if err != nil {
		return UpgradeResult{}, fmt.Errorf("read candidate binary %s: %w", srcPath, err)
	}
	res := UpgradeResult{
		Source:         "local:" + srcPath,
		CurrentVersion: opts.CurrentVersion,
		BinaryPath:     targetPath,
		NewSHA256:      sha256Hex(newBytes),
	}
	return applyUpgradedBinary(opts, targetPath, newBytes, res)
}

func applyUpgradedBinary(opts UpgradeOptions, targetPath string, newBytes []byte, res UpgradeResult) (UpgradeResult, error) {
	if err := checkUpgradePrivileges(targetPath); err != nil {
		return res, err
	}

	var out UpgradeResult
	err := withUpgradeLock(func() error {
		currentBytes, err := os.ReadFile(targetPath)
		if err != nil {
			return fmt.Errorf("read installed binary %s: %w", targetPath, err)
		}
		oldSHA := sha256Hex(currentBytes)
		newSHA := sha256Hex(newBytes)
		res.OldSHA256 = oldSHA
		res.NewSHA256 = newSHA
		res.BinaryPath = targetPath

		if oldSHA == newSHA && !opts.Force {
			res.State = "unchanged"
			res.Unchanged = true
			out = res
			return nil
		}

		// Smoke-test the candidate binary before touching the installed executable.
		detectedVer, err := smokeTestCandidateBinary(newBytes)
		if err != nil {
			return fmt.Errorf("candidate binary failed smoke test: %w", err)
		}
		if res.TargetVersion == "" && detectedVer != "" {
			res.TargetVersion = detectedVer
		}

		// Verify live gateway state before mutating if a gateway config is present.
		guardCfgPath, hasGuard, err := preUpgradeGuardCheck(opts)
		if err != nil {
			return err
		}

		// Ensure target filesystem has enough free space for atomic temp write + headroom.
		if err := checkTargetFreeSpace(filepath.Dir(targetPath), uint64(len(newBytes))+diskHeadroomBytes); err != nil {
			return err
		}

		backupDir := opts.BackupDir
		if backupDir == "" {
			backupDir = defaultUpgradeBackupDir(targetPath)
		}
		if !filepath.IsAbs(backupDir) || filepath.Clean(backupDir) != backupDir || backupDir == "/" {
			return fmt.Errorf("upgrade backup directory must be a canonical absolute path")
		}
		if err := os.MkdirAll(backupDir, 0700); err != nil {
			return err
		}
		backupBin := filepath.Join(backupDir, "clatch.prev")
		if err := system.WriteAtomic(backupBin, currentBytes, 0700); err != nil {
			return err
		}
		res.BackupPath = backupBin

		if err := system.WriteAtomic(targetPath, newBytes, 0755); err != nil {
			return err
		}

		if err := postUpgradeVerify(targetPath, guardCfgPath, hasGuard, opts); err != nil {
			restoreErr := system.WriteAtomic(targetPath, currentBytes, 0755)
			res.GuardVerified = false
			res.State = "rolled_back"
			out = res
			return errors.Join(fmt.Errorf("upgraded binary failed verification (rolled back): %w", err), restoreErr)
		}

		res.GuardVerified = hasGuard && !opts.SkipVerify
		res.State = "upgraded"
		out = res
		return nil
	})
	if err != nil && out.State == "" {
		return res, err
	}
	return out, err
}

func resolveUpgradeTarget(opts UpgradeOptions) (targetPath string, selfReplace bool, err error) {
	if opts.TargetPath != "" {
		return opts.TargetPath, false, nil
	}
	exe, err := currentExecutablePath()
	if err != nil {
		return "", false, err
	}

	// Preserve legacy `/tmp/clatch-new upgrade` workflow on Linux:
	// when invoked from a non-system path with no online flags and an installed system binary exists.
	if opts.FromFile == "" && opts.ToVersion == "" && !opts.CheckOnly {
		if installed, ok := detectInstalledSystemBinary(); ok && exe != installed {
			if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") || strings.HasPrefix(exe, "/root/") {
				return installed, true, nil
			}
		}
	}
	return exe, false, nil
}

func currentExecutablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

func postUpgradeVerify(targetPath, cfgPath string, hasGuard bool, opts UpgradeOptions) error {
	if cfgPath != "" && !hasGuard {
		// Saved, inactive Mac installation. The replacement must understand
		// its plan and the guard must still be verifiably inactive.
		if _, err := system.Command("", targetPath, "install", "plan", "--config", cfgPath, "--json"); err != nil {
			return err
		}
		path, active, err := preUpgradeGuardCheck(opts)
		if err != nil {
			return err
		}
		if path != cfgPath || active {
			return errors.New("inactive guard changed during upgrade")
		}
		return nil
	}
	if hasGuard && !opts.SkipVerify && os.Geteuid() == 0 {
		if _, err := system.Command("", targetPath, "guard", "verify", "--config", cfgPath, "--json"); err != nil {
			return err
		}
		return nil
	}
	_, err := system.Command("", targetPath, "version", "--json")
	return err
}

func defaultTempUpgradeBackupDir() string {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	return filepath.Join(os.TempDir(), fmt.Sprintf("clatch-upgrade-%s", stamp))
}

func smokeTestCandidateBinary(data []byte) (string, error) {
	tmp, err := os.CreateTemp("", "clatch-candidate-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0700); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := system.CommandContext(ctx, "", tmpPath, "version", "--json")
	if err != nil {
		return "", fmt.Errorf("exec %s version --json: %w", tmpPath, err)
	}
	var parsed struct {
		Version string `json:"version"`
		GOOS    string `json:"goos"`
		GOARCH  string `json:"goarch"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || parsed.Version == "" {
		return "", fmt.Errorf("unexpected version output from candidate binary: %s", strings.TrimSpace(string(out)))
	}
	return parsed.Version, nil
}

func newUpgradeHTTPClient(proxyRaw string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if strings.TrimSpace(proxyRaw) != "" {
		parsed, err := url.Parse(strings.TrimSpace(proxyRaw))
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil, fmt.Errorf("invalid --proxy URL %q (expected http://, https://, or socks5://host:port)", proxyRaw)
		}
		switch strings.ToLower(parsed.Scheme) {
		case "http", "https", "socks5", "socks5h":
			transport.Proxy = http.ProxyURL(parsed)
		default:
			return nil, fmt.Errorf("unsupported --proxy scheme %q (expected http, https, socks5, or socks5h)", parsed.Scheme)
		}
	} else {
		transport.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Minute,
	}, nil
}

func fetchGitHubRelease(ctx context.Context, client *http.Client, apiBase, repo, tag, currentVer string) (githubRelease, error) {
	apiBase = strings.TrimRight(apiBase, "/")
	var endpoint string
	if strings.TrimSpace(tag) == "" || strings.EqualFold(strings.TrimSpace(tag), "latest") {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	} else {
		normalized := strings.TrimSpace(tag)
		if !strings.HasPrefix(normalized, "v") {
			normalized = "v" + normalized
		}
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", apiBase, repo, url.PathEscape(normalized))
	}

	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return githubRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", upgradeUserAgent(currentVer))
	if token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return githubRelease{}, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumsBytes))
	if err != nil {
		return githubRelease{}, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return githubRelease{}, fmt.Errorf("release not found at %s", endpoint)
	}
	if resp.StatusCode != http.StatusOK {
		return githubRelease{}, fmt.Errorf("GitHub API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return githubRelease{}, fmt.Errorf("decode GitHub release metadata: %w", err)
	}
	if rel.TagName == "" {
		return githubRelease{}, fmt.Errorf("GitHub release metadata missing tag_name")
	}
	return rel, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, limit int64, currentVer string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", upgradeUserAgent(currentVer))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d downloading %s: %s", resp.StatusCode, rawURL, strings.TrimSpace(string(snippet)))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download exceeds maximum allowed size (%d bytes)", limit)
	}
	return data, nil
}

func parseSHA256Sums(data []byte, assetName string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if name == assetName {
			if len(sum) != 64 {
				return "", fmt.Errorf("invalid SHA-256 digest length for %s", assetName)
			}
			if _, err := hex.DecodeString(sum); err != nil {
				return "", fmt.Errorf("invalid SHA-256 digest for %s: %w", assetName, err)
			}
			return sum, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("asset %s not found in SHA256SUMS", assetName)
}

func findAsset(assets []githubAsset, name string) (githubAsset, bool) {
	for _, a := range assets {
		if a.Name == name && a.BrowserDownloadURL != "" {
			return a, true
		}
	}
	return githubAsset{}, false
}

func releaseAssetName(goos, goarch string) string {
	arch := goarch
	if goos == "linux" && goarch == "arm" {
		arch = "armv7"
	}
	name := fmt.Sprintf("clatch-%s-%s", goos, arch)
	if goos == "windows" {
		return name + ".exe"
	}
	return name
}

func upgradeUserAgent(currentVer string) string {
	if currentVer == "" {
		currentVer = "dev"
	}
	return fmt.Sprintf("clatch/%s (%s/%s)", currentVer, runtime.GOOS, runtime.GOARCH)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func wrapUpgradeNetworkError(err error, proxyURL string) error {
	if err == nil {
		return nil
	}
	if proxyURL == "" && os.Getenv("HTTPS_PROXY") == "" && os.Getenv("https_proxy") == "" && os.Getenv("ALL_PROXY") == "" {
		return fmt.Errorf("%w (if this gateway blocks direct GitHub egress, pass --proxy or set HTTPS_PROXY, or use --from for offline upgrade)", err)
	}
	return err
}
