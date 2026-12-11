package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeMockBinary(version string, failSecondExec bool) []byte {
	if failSecondExec {
		// Fails when invoked from the installed path (contains "/installed/"), succeeds in temp smoke test.
		return []byte(fmt.Sprintf(`#!/bin/sh
case "$0" in
  */installed/*)
    echo "simulated post-swap failure" >&2
    exit 1
    ;;
esac
echo '{"version":"%s","goos":"%s","goarch":"%s"}'
`, version, runtime.GOOS, runtime.GOARCH))
	}
	return []byte(fmt.Sprintf(`#!/bin/sh
echo '{"version":"%s","goos":"%s","goarch":"%s"}'
`, version, runtime.GOOS, runtime.GOARCH))
}

func TestReleaseAssetName(t *testing.T) {
	cases := []struct {
		goos, goarch, want string
	}{
		{"linux", "amd64", "clatch-linux-amd64"},
		{"linux", "arm64", "clatch-linux-arm64"},
		{"linux", "arm", "clatch-linux-armv7"},
		{"linux", "riscv64", "clatch-linux-riscv64"},
		{"darwin", "arm64", "clatch-darwin-arm64"},
		{"darwin", "amd64", "clatch-darwin-amd64"},
		{"windows", "amd64", "clatch-windows-amd64.exe"},
		{"windows", "arm64", "clatch-windows-arm64.exe"},
	}
	for _, tc := range cases {
		if got := releaseAssetName(tc.goos, tc.goarch); got != tc.want {
			t.Errorf("releaseAssetName(%q, %q) = %q, want %q", tc.goos, tc.goarch, got, tc.want)
		}
	}
}

func TestUpgradeOnlineCheckApplyMismatchAndRollback(t *testing.T) {
	assetName := releaseAssetName(runtime.GOOS, runtime.GOARCH)
	oldBin := makeMockBinary("v0.1.0", false)
	newBin := makeMockBinary("v0.2.0", false)
	badPostBin := makeMockBinary("v0.3.0", true)

	goodSHA := sha256Hex(newBin)
	badPostSHA := sha256Hex(badPostBin)

	var srv *httptest.Server
	serveCorruptSHA := false
	serveFailPost := false

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/3Craft/Clatch/releases/latest", "/repos/3Craft/Clatch/releases/tags/v0.2.0":
			tag := "v0.2.0"
			binSize := int64(len(newBin))
			if serveFailPost {
				tag = "v0.3.0"
				binSize = int64(len(badPostBin))
			}
			rel := githubRelease{
				TagName: tag,
				HTMLURL: "https://github.com/3Craft/Clatch/releases/tag/" + tag,
				Assets: []githubAsset{
					{Name: assetName, Size: binSize, BrowserDownloadURL: srv.URL + "/download/" + assetName},
					{Name: "SHA256SUMS", Size: 128, BrowserDownloadURL: srv.URL + "/download/SHA256SUMS"},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/SHA256SUMS":
			sum := goodSHA
			if serveFailPost {
				sum = badPostSHA
			}
			if serveCorruptSHA {
				sum = strings.Repeat("0", 64)
			}
			fmt.Fprintf(w, "%s  %s\n", sum, assetName)
		case "/download/" + assetName:
			if serveFailPost {
				_, _ = w.Write(badPostBin)
			} else {
				_, _ = w.Write(newBin)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	installedDir := filepath.Join(dir, "installed")
	if err := os.MkdirAll(installedDir, 0755); err != nil {
		t.Fatal(err)
	}
	targetBin := filepath.Join(installedDir, "clatch")
	if err := os.WriteFile(targetBin, oldBin, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. --check reports update available without touching disk.
	checkRes, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "v0.1.0",
		TargetPath:     targetBin,
		APIBaseURL:     srv.URL,
		CheckOnly:      true,
		SkipVerify:     true,
	})
	if err != nil || checkRes.State != "check" || !checkRes.UpdateAvailable || checkRes.TargetVersion != "v0.2.0" {
		t.Fatalf("unexpected check result: %+v err=%v", checkRes, err)
	}

	if runtime.GOOS == "windows" {
		// A running Windows executable must be updated after it exits.
		for _, source := range []string{"", targetBin} {
			_, err := Upgrade(context.Background(), UpgradeOptions{TargetPath: targetBin, FromFile: source, APIBaseURL: srv.URL})
			if err == nil || !strings.Contains(err.Error(), "manual replacement") {
				t.Fatalf("expected manual update instructions, got %v", err)
			}
		}
		if got, err := os.ReadFile(targetBin); err != nil || sha256Hex(got) != sha256Hex(oldBin) {
			t.Fatalf("Windows update check changed the installed executable: %v", err)
		}
		return
	}

	// 2. Corrupted SHA256SUMS aborts before replacing binary.
	serveCorruptSHA = true
	if _, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "v0.1.0",
		TargetPath:     targetBin,
		APIBaseURL:     srv.URL,
		BackupDir:      filepath.Join(dir, "bak-corrupt"),
		SkipVerify:     true,
	}); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
	}
	serveCorruptSHA = false

	// 3. Valid online upgrade atomically replaces binary and keeps backup.
	upRes, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "v0.1.0",
		TargetPath:     targetBin,
		APIBaseURL:     srv.URL,
		BackupDir:      filepath.Join(dir, "bak-v020"),
		SkipVerify:     true,
	})
	if err != nil || upRes.State != "upgraded" || upRes.NewSHA256 != goodSHA || upRes.OldSHA256 != sha256Hex(oldBin) {
		t.Fatalf("online upgrade failed: %+v err=%v", upRes, err)
	}
	gotBytes, err := os.ReadFile(targetBin)
	if err != nil || sha256Hex(gotBytes) != goodSHA {
		t.Fatalf("installed binary was not updated")
	}
	bakBytes, err := os.ReadFile(upRes.BackupPath)
	if err != nil || sha256Hex(bakBytes) != sha256Hex(oldBin) {
		t.Fatalf("backup binary mismatch: err=%v", err)
	}

	// 4. Repeat upgrade on same version short-circuits cleanly as unchanged.
	unchangedRes, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "v0.2.0",
		TargetPath:     targetBin,
		APIBaseURL:     srv.URL,
		SkipVerify:     true,
	})
	if err != nil || !unchangedRes.Unchanged || unchangedRes.State != "unchanged" {
		t.Fatalf("expected unchanged upgrade, got %+v err=%v", unchangedRes, err)
	}

	// 5. Post-swap verification failure rolls back installed binary automatically.
	serveFailPost = true
	rbRes, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "v0.2.0",
		TargetPath:     targetBin,
		APIBaseURL:     srv.URL,
		BackupDir:      filepath.Join(dir, "bak-rb"),
		SkipVerify:     true,
	})
	if err == nil || rbRes.State != "rolled_back" {
		t.Fatalf("expected rollback on post-swap verify failure, got res=%+v err=%v", rbRes, err)
	}
	afterRB, err := os.ReadFile(targetBin)
	if err != nil || sha256Hex(afterRB) != goodSHA {
		t.Fatalf("binary was not restored after rollback")
	}

	// 6. Offline --from local upgrade works without network.
	localSrc := filepath.Join(dir, "local-new")
	if err := os.WriteFile(localSrc, oldBin, 0755); err != nil {
		t.Fatal(err)
	}
	localRes, err := Upgrade(context.Background(), UpgradeOptions{
		CurrentVersion: "v0.2.0",
		TargetPath:     targetBin,
		FromFile:       localSrc,
		BackupDir:      filepath.Join(dir, "bak-local"),
		SkipVerify:     true,
	})
	if err != nil || localRes.State != "upgraded" || localRes.TargetVersion != "v0.1.0" {
		t.Fatalf("offline --from upgrade failed: %+v err=%v", localRes, err)
	}
}
