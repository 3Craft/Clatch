// Package desktopupdate reads official desktop releases. Unlike CLI upgrades,
// desktop updates never accept alternate repositories, tokens or local files.
package desktopupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// The packagers stamp both the GUI and Linux helper. Use a delimited value
// that can be checked before installation even in stripped, trimpath builds.
const stampPrefix = "clatch-desktop-version["

var buildStamp = stampPrefix + "dev]"
var Version = strings.TrimSuffix(strings.TrimPrefix(buildStamp, stampPrefix), "]")

const (
	latestURL   = "https://api.github.com/repos/3Craft/Clatch/releases/latest"
	releasesURL = "https://github.com/3Craft/Clatch/releases/"
	maxPackage  = 96 << 20
	maxManifest = 64 << 10
)

var (
	ErrNetwork       = errors.New("could not reach GitHub releases")
	ErrRateLimit     = errors.New("GitHub rate limit exceeded")
	ErrRelease       = errors.New("invalid or incomplete desktop release")
	ErrIntegrity     = errors.New("desktop package verification failed")
	ErrLocation      = errors.New("cannot update this installation in place")
	ErrInstall       = errors.New("desktop installation failed")
	ErrRecord        = errors.New("invalid gateway installation record")
	ErrHelperNetwork = errors.New("system helper could not confirm the release on GitHub")
	ErrTrial         = errors.New("finish the gateway trial before updating the desktop")
)

func Stable(v string) bool {
	return len(v) > 0 && len(v) <= 64 && semver.Canonical(v) == v && semver.Prerelease(v) == ""
}

type Release struct {
	Tag     string
	Package Asset
	sums    Asset
}

func (r Release) NewerThan(current string) bool {
	return Stable(current) && Stable(r.Tag) && semver.Compare(r.Tag, current) > 0
}

func (r Release) NotesURL() string {
	if !Stable(r.Tag) {
		return releasesURL + "latest"
	}
	return releasesURL + "tag/" + r.Tag
}

type Asset struct {
	Name   string
	Size   int64
	Digest string
	State  string
}

func (a Asset) valid(limit int64) bool {
	hash, found := strings.CutPrefix(a.Digest, "sha256:")
	_, err := hex.DecodeString(hash)
	return a.State == "uploaded" && a.Size > 0 && a.Size <= limit && found && len(hash) == 64 && err == nil
}

func (a Asset) matches(data []byte) bool {
	sum := sha256.Sum256(data)
	return int64(len(data)) == a.Size && a.Digest == "sha256:"+hex.EncodeToString(sum[:])
}

// Keep only the exact release files we can install on this machine. Never
// use a URL or a filesystem path supplied by the remote JSON.
func parseRelease(data []byte, platform, arch string) (Release, error) {
	var meta struct {
		Tag               string `json:"tag_name"`
		Draft, Prerelease bool
		Assets            []Asset
	}
	if json.Unmarshal(data, &meta) != nil || !Stable(meta.Tag) || meta.Draft || meta.Prerelease ||
		(arch != "amd64" && arch != "arm64") {
		return Release{}, ErrRelease
	}
	base := "clatch-desktop-" + platform + "-" + arch
	var name, alternate string
	switch platform {
	case "darwin":
		name, alternate = base+".zip", base+"-adhoc.zip"
	case "windows":
		name = base + ".exe"
	case "linux":
		name = base + ".tar.gz"
	default:
		return Release{}, ErrRelease
	}
	r := Release{Tag: meta.Tag}
	for _, a := range meta.Assets {
		switch {
		case a.Name == "SHA256SUMS":
			if r.sums.Name != "" || !a.valid(maxManifest) {
				return Release{}, ErrRelease
			}
			r.sums = a
		case a.Name == name || alternate != "" && a.Name == alternate:
			if r.Package.Name != "" || !a.valid(maxPackage) {
				return Release{}, ErrRelease
			}
			r.Package = a
		}
	}
	if r.Package.Name == "" || r.sums.Name == "" {
		return Release{}, ErrRelease
	}
	return r, nil
}

// Source uses the desktop's proxy settings. The privileged Linux helper
// creates a separate source and obtains its own metadata over HTTPS.
type Source struct {
	Transport http.RoundTripper
}

func (s Source) Check(ctx context.Context) (Release, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	data, err := s.get(ctx, latestURL, 1<<20, nil)
	if err != nil {
		return Release{}, err
	}
	return parseRelease(data, runtime.GOOS, runtime.GOARCH)
}

// Download binds the bytes to both the release seen at confirmation and
// its published SHA256SUMS. A republished asset requires a fresh check.
func (s Source) Download(ctx context.Context, r Release, progress func(int)) ([]byte, error) {
	if !r.NewerThan(Version) || !r.Package.valid(maxPackage) || !r.sums.valid(maxManifest) {
		return nil, ErrRelease
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	base := releasesURL + "download/" + r.Tag + "/"
	sums, err := s.get(ctx, base+"SHA256SUMS", r.sums.Size, nil)
	if err != nil {
		return nil, err
	}
	if !r.sums.matches(sums) || !r.listed(sums) {
		return nil, ErrIntegrity
	}
	data, err := s.get(ctx, base+r.Package.Name, r.Package.Size, progress)
	if err != nil {
		return nil, err
	}
	if !r.Package.matches(data) {
		return nil, ErrIntegrity
	}
	return data, nil
}

func (r Release) listed(sums []byte) bool {
	found := false
	for line := range strings.SplitSeq(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.TrimPrefix(fields[1], "*") != r.Package.Name {
			continue
		}
		if found || len(fields) != 2 || "sha256:"+fields[0] != r.Package.Digest {
			return false
		}
		found = true
	}
	return found
}

// ReadVerified authenticates untrusted stdin against the helper's own
// release metadata. No path, hash, or executable is accepted as an argument.
func (r Release) ReadVerified(in io.Reader) ([]byte, error) {
	if !r.NewerThan(Version) || !r.Package.valid(maxPackage) {
		return nil, ErrRelease
	}
	data, err := io.ReadAll(io.LimitReader(in, r.Package.Size+1))
	if err != nil || !r.Package.matches(data) {
		return nil, ErrIntegrity
	}
	return data, nil
}

func redirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || via[0].URL.Host != "github.com" || req.URL.Scheme != "https" || req.URL.User != nil {
		return ErrRelease
	}
	switch req.URL.Host {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil
	}
	return ErrRelease
}

func (s Source) get(ctx context.Context, target string, limit int64, progress func(int)) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, ErrRelease
	}
	req.Header.Set("User-Agent", "Clatch-Desktop")
	req.Header.Set("Accept-Encoding", "identity")
	if target == latestURL {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	client := http.Client{Transport: s.Transport, CheckRedirect: redirect}
	res, err := client.Do(req)
	if err != nil {
		return nil, ErrNetwork
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests, http.StatusForbidden:
		return nil, ErrRateLimit
	case http.StatusNotFound:
		return nil, ErrRelease
	default:
		return nil, ErrNetwork
	}
	if res.ContentLength > limit {
		return nil, ErrIntegrity
	}
	var buf bytes.Buffer
	if res.ContentLength > 0 {
		buf.Grow(int(res.ContentLength))
	}
	var w io.Writer = &buf
	if progress != nil {
		w = &progressWriter{out: &buf, size: limit, progress: progress}
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, ErrNetwork
	}
	if n > limit {
		return nil, ErrIntegrity
	}
	return buf.Bytes(), nil
}

type progressWriter struct {
	out      *bytes.Buffer
	size     int64
	last     int
	progress func(int)
}

func (w *progressWriter) Write(data []byte) (int, error) {
	n, err := w.out.Write(data)
	if pct := int(int64(w.out.Len()) * 100 / w.size); pct > w.last && pct <= 100 {
		w.last = pct
		w.progress(pct)
	}
	return n, err
}
