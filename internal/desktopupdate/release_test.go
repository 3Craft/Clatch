package desktopupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestStableUpgradeOnly(t *testing.T) {
	newRelease := Release{Tag: "v0.14.0"}
	for _, v := range []string{"v0.9.5", "v0.13.999", "v0.0.0"} {
		if !newRelease.NewerThan(v) {
			t.Errorf("missed upgrade from %s", v)
		}
	}
	for _, v := range []string{"dev", "0.13.0", "v0.12", "v0.1.2-5-gdeadbee", "v0.4.0+build", "v0.14.0", "v0.14.1", "v0.100.0", "v1.0.0"} {
		if newRelease.NewerThan(v) {
			t.Errorf("offered upgrade from %s", v)
		}
	}
	if got := (Release{Tag: "../evil"}).NotesURL(); got != releasesURL+"latest" {
		t.Fatal(got)
	}
}

func asset(name string, data []byte) Asset {
	return Asset{Name: name, Size: int64(len(data)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data)), State: "uploaded"}
}

func metadata(tag string, assets ...Asset) []byte {
	raw, _ := json.Marshal(map[string]any{"tag_name": tag, "assets": assets, "html_url": "https://example.org/not-a-release"})
	return raw
}

func TestDesktopAssets(t *testing.T) {
	sums := asset("SHA256SUMS", []byte("sums"))
	for _, arch := range []string{"amd64", "arm64"} {
		for _, tc := range []struct{ platform, ext string }{
			{"darwin", "-adhoc.zip"}, {"darwin", ".zip"}, {"linux", ".tar.gz"}, {"windows", ".exe"},
		} {
			name := "clatch-desktop-" + tc.platform + "-" + arch + tc.ext
			pkg := asset(name, []byte("app"))
			raw := metadata("v1.2.3", sums, asset(strings.Replace(name, "-desktop", "", 1), []byte("cli")), pkg)
			r, err := parseRelease(raw, tc.platform, arch)
			if err != nil || r.Package != pkg || r.NotesURL() != releasesURL+"tag/v1.2.3" {
				t.Fatalf("%s %v %v", name, r, err)
			}
		}
	}
	pkg := asset("clatch-desktop-darwin-arm64.zip", []byte("app"))
	valid := metadata("v1.2.3", pkg, sums)
	for i, raw := range [][]byte{
		nil, []byte("{"), metadata("v1.2.3-beta.1", pkg, sums), metadata("v2", pkg, sums),
		metadata("v1.2.3", sums), metadata("v1.2.3", pkg), metadata("v1.2.3", pkg, sums, pkg),
		metadata("v1.2.3", pkg, sums, asset("clatch-desktop-darwin-arm64-adhoc.zip", []byte("extra"))),
		bytes.ReplaceAll(valid, []byte("uploaded"), []byte("open")),
		bytes.ReplaceAll(valid, []byte("sha256:"), []byte("md5:")),
		bytes.ReplaceAll(valid, []byte("arm64"), []byte("amd64")),
		bytes.ReplaceAll(valid, []byte("clatch-desktop"), []byte("../clatch-desktop")),
		bytes.Replace(valid, []byte("{"), []byte(`{"prerelease":true,`), 1),
		bytes.Replace(valid, []byte("{"), []byte(`{"draft":true,`), 1),
	} {
		if _, err := parseRelease(raw, "darwin", "arm64"); !errors.Is(err, ErrRelease) {
			t.Errorf("accepted invalid release %d", i)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func response(data []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: -1}
}

func TestDownloadBindsBothDigests(t *testing.T) {
	original := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = original })
	t.Setenv("GITHUB_TOKEN", "must-not-be-sent")
	t.Setenv("CLATCH_UPGRADE_REPO", "example/untrusted")
	const tag = "v1.2.3"
	pkgData := []byte("desktop package")
	name := "clatch-desktop-" + runtime.GOOS + "-" + runtime.GOARCH + map[string]string{"darwin": "-adhoc.zip", "windows": ".exe", "linux": ".tar.gz"}[runtime.GOOS]
	pkg := asset(name, pkgData)
	line := fmt.Sprintf("%x  %s\n", sha256.Sum256(pkgData), name)
	for _, tc := range []struct {
		name                string
		sums, data          string
		replaceManifest, ok bool
	}{
		{"valid", line, string(pkgData), false, true},
		{"manifest changed", line, string(pkgData), true, false},
		{"modified binary", line, "desktop packagE", false, false},
		{"short body", line, "desktop", false, false},
		{"oversize", line, "desktop package!", false, false},
		{"missing entry", "", string(pkgData), false, false},
		{"duplicate", line + line, string(pkgData), false, false},
		{"different file", strings.Replace(line, name, "dir/"+name, 1), string(pkgData), false, false},
		{"mismatched hash", strings.Repeat("0", 64) + "  " + name, string(pkgData), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sums := []byte("other  file\n" + tc.sums)
			meta := metadata(tag, pkg, asset("SHA256SUMS", sums))
			source := Source{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") != "" || req.Method != http.MethodGet {
					t.Fatalf("unexpected request %v", req.URL)
				}
				switch req.URL.String() {
				case latestURL:
					return response(meta), nil
				case releasesURL + "download/" + tag + "/SHA256SUMS":
					if tc.replaceManifest {
						sums[0]++
					}
					return response(sums), nil
				case releasesURL + "download/" + tag + "/" + name:
					return response([]byte(tc.data)), nil
				}
				t.Fatalf("wrong URL %v", req.URL)
				return nil, ErrNetwork
			})}
			r, err := source.Check(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			last := 0
			b, err := source.Download(t.Context(), r, func(p int) {
				if p <= last || p > 100 {
					t.Fatalf("progress %d after %d", p, last)
				}
				last = p
			})
			if tc.ok {
				if err != nil || !bytes.Equal(b, pkgData) || last != 100 {
					t.Fatal(b, err, last)
				}
				if _, err := r.ReadVerified(bytes.NewReader(b)); err != nil {
					t.Fatal(err)
				}
				if _, err := r.ReadVerified(strings.NewReader(tc.data + "x")); !errors.Is(err, ErrIntegrity) {
					t.Fatal(err)
				}
			} else if !errors.Is(err, ErrIntegrity) || len(b) != 0 {
				t.Fatal(b, err)
			}
		})
	}
}

func TestBadResponsesAndRedirects(t *testing.T) {
	origin, _ := http.NewRequest(http.MethodGet, releasesURL, nil)
	for _, target := range []string{"https://github.com/redirect", "http://release-assets.githubusercontent.com/image", "https://release-assets.githubusercontent.com.example.com/image", "https://user@objects.githubusercontent.com/", "https://127.0.0.1/image"} {
		u, _ := url.Parse(target)
		if redirect(&http.Request{URL: u}, []*http.Request{origin}) == nil {
			t.Fatal(target)
		}
	}
	assetURL, _ := url.Parse("https://release-assets.githubusercontent.com/image?test=1")
	if err := redirect(&http.Request{URL: assetURL}, []*http.Request{origin}); err != nil {
		t.Fatal(err)
	}
	for status, want := range map[int]error{404: ErrRelease, 403: ErrRateLimit, 429: ErrRateLimit, 500: ErrNetwork, 200: ErrIntegrity} {
		src := Source{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
			res := response(nil)
			res.StatusCode = status
			res.ContentLength = 1<<20 + 1
			return res, nil
		})}
		if _, err := src.Check(t.Context()); !errors.Is(err, want) {
			t.Fatal(status, err)
		}
	}
}

// Opt in locally to exercise the live public endpoints without installing.
func TestPublishedDesktopRelease(t *testing.T) {
	if os.Getenv("CLATCH_TEST_RELEASE_DOWNLOAD") != "1" {
		t.Skip("opt-in GitHub download")
	}
	source := Source{}
	r, err := source.Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	previous := Version
	Version = "v0.0.0"
	defer func() { Version = previous }()
	data, err := source.Download(context.Background(), r, nil)
	if err != nil {
		t.Fatal(r.Tag, r.Package.Name, err)
	}
	t.Logf("%s %s %d verified bytes", r.Tag, r.Package.Name, len(data))
}
