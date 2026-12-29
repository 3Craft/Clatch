package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const modulePrefix = "clatch-gateway/"

// TestPackageLayeringAndBoundaries enforces acyclic layered dependencies across
// all Go files regardless of OS build tags (so macOS hosts check *_linux.go too).
func TestPackageLayeringAndBoundaries(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	allowedInternalImports := map[string][]string{
		"cmd/clatch":                    {"internal/bootstrap", "internal/cli"},
		"cmd/clatch-reader":             {"internal/client/maccli", "internal/macreader"},
		"internal/macreader":            {"internal/bootstrap", "internal/client", "internal/macos", "internal/macreader/protocol", "internal/policy"},
		"internal/macreader/protocol":   {"internal/policy"},
		"cmd/clatch-desktop-helper":     {"internal/client/linuxcli"},
		"internal/client/linuxcli":      {"internal/client", "internal/deploy", "internal/desktopupdate", "internal/geoip", "internal/health", "internal/policy", "internal/system"},
		"internal/desktopupdate":        {},
		"internal/identity":             {},
		"internal/system":               {},
		"internal/winguard":             {},
		"internal/client":               {"internal/client/ipscore", "internal/desktopupdate", "internal/geoip", "internal/winguard", "internal/policy"},
		"internal/client/ipscore":       {"internal/health"},
		"internal/client/winhost":       {"internal/client", "internal/health", "internal/policy", "internal/system", "internal/winguard"},
		"internal/client/maccli":        {"internal/health", "internal/macreader/protocol", "internal/policy", "internal/geoip", "internal/identity", "internal/client", "internal/proxy", "internal/system"},
		"apps/desktop":                  {"internal/client", "internal/client/winhost", "internal/client/maccli", "internal/client/linuxcli", "apps/desktop/internal/shell"},
		"apps/desktop/internal/ui":      {"internal/client", "apps/desktop/assets", "apps/desktop/internal/i18n"},
		"apps/desktop/internal/shell":   {"internal/client", "internal/system", "apps/desktop/assets", "apps/desktop/internal/updater", "apps/desktop/internal/ui", "apps/desktop/internal/i18n", "apps/desktop/internal/wintray"},
		"apps/desktop/internal/updater": {"internal/client/linuxcli", "internal/client/winhost", "internal/desktopupdate", "internal/identity", "internal/system"},
		"apps/desktop/internal/wintray": {},
		"apps/desktop/internal/i18n":    {"internal/client", "internal/desktopupdate"},
		"apps/desktop/assets":           {},
		"internal/device":               {"internal/system"},
		"internal/geoip":                {},
		"internal/policy":               {"internal/geoip", "internal/identity", "internal/system"},
		"internal/guard":                {"internal/policy", "internal/system"},
		"internal/firewall":             {"internal/identity", "internal/policy", "internal/system"},
		"internal/proxy":                {"internal/policy", "internal/system"},
		"internal/pause":                {"internal/policy", "internal/system"},
		"internal/engine":               {"internal/pause", "internal/policy", "internal/system"},
		"internal/health":               {"internal/policy", "internal/system"},
		"internal/diagnostic":           {"internal/policy", "internal/system"},
		"internal/macos":                {"internal/identity", "internal/engine", "internal/firewall", "internal/pause", "internal/policy", "internal/system"},
		"internal/gateway":              {"internal/device", "internal/engine", "internal/firewall", "internal/guard", "internal/health", "internal/pause", "internal/policy", "internal/proxy", "internal/system"},
		"internal/handoff":              {"internal/gateway", "internal/policy", "internal/proxy", "internal/system"},
		"internal/capture":              {"internal/device", "internal/firewall", "internal/gateway", "internal/pause", "internal/policy", "internal/proxy", "internal/system"},
		"internal/deploy":               {"internal/firewall", "internal/gateway", "internal/guard", "internal/macos", "internal/pause", "internal/policy", "internal/proxy", "internal/system"},
		"internal/bootstrap":            {"internal/capture", "internal/deploy", "internal/engine", "internal/gateway", "internal/macos", "internal/policy"},
		"internal/cli":                  {"internal/identity", "internal/capture", "internal/deploy", "internal/diagnostic", "internal/engine", "internal/firewall", "internal/gateway", "internal/guard", "internal/handoff", "internal/health", "internal/macos", "internal/pause", "internal/policy", "internal/proxy", "internal/system", "internal/winguard"},
	}

	fset := token.NewFileSet()
	for _, dir := range []string{"cmd", "internal", "apps/desktop"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			pkg := filepath.ToSlash(filepath.Dir(rel))
			allowed, known := allowedInternalImports[pkg]
			if !known {
				t.Errorf("unregistered internal package %q (%s): add its layer boundary to TestPackageLayeringAndBoundaries", pkg, rel)
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				t.Errorf("parse %s: %v", rel, err)
				return nil
			}
			for _, imp := range file.Imports {
				target := strings.Trim(imp.Path.Value, `"`)
				if !strings.HasPrefix(pkg, "apps/desktop/") && pkg != "apps/desktop" &&
					(strings.HasPrefix(target, "github.com/egoist/mygo") || strings.HasPrefix(target, modulePrefix+"apps/")) {
					t.Errorf("%s imports desktop dependency %s", rel, target)
				}
				if pkg == "internal/firewall" && target == "os/exec" {
					t.Errorf("%s imports os/exec: internal/firewall must stay pure rendering (use internal/system or caller for exec)", rel)
				}
				if !strings.HasPrefix(target, modulePrefix) {
					continue
				}
				local := strings.TrimPrefix(target, modulePrefix)
				if strings.HasPrefix(local, "cmd/") {
					t.Errorf("%s imports %s: internal packages must not depend on cmd/", rel, local)
					continue
				}
				if !slices.Contains(allowed, local) {
					t.Errorf("%s (pkg %s) imports disallowed internal package %s (allowed: %v)", rel, pkg, local, allowed)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}

// TestCanonicalExitAndAtomicWriteHygiene ensures CLI commands do not bypass
// emitResult via ad-hoc os.Exit calls and production file writes go through
// internal/system atomic helpers (except allowlisted temp staging).
func TestCanonicalExitAndAtomicWriteHygiene(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	allowWriteFile := map[string]bool{
		"internal/macos/stage.go": true, // writes ephemeral staging files inside os.MkdirTemp
	}
	// Each command owns its exit status at a single entry point.
	exits := map[string]int{"cmd/clatch/main.go": 0, "cmd/clatch-reader/main_darwin.go": 0, "cmd/clatch-desktop-helper/main_linux.go": 0}
	fset := token.NewFileSet()

	for _, dir := range []string{"cmd", "internal", "apps/desktop"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Errorf("parse %s: %v", relSlash, err)
				return nil
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				ident, ok := sel.X.(*ast.Ident)
				if !ok || ident.Name != "os" {
					return true
				}
				switch sel.Sel.Name {
				case "Exit":
					if _, ok := exits[relSlash]; ok {
						exits[relSlash]++
					} else {
						t.Errorf("%s calls os.Exit directly; return an error through execute()/emitResult instead", relSlash)
					}
				case "WriteFile":
					if !strings.HasPrefix(relSlash, "internal/system/") && !allowWriteFile[relSlash] {
						t.Errorf("%s calls os.WriteFile directly; use internal/system atomic write helpers", relSlash)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	for name, count := range exits {
		if count != 1 {
			t.Errorf("expected exactly 1 os.Exit call in %s, found %d", name, count)
		}
	}
}

// TestDocsIntegrity checks repository markdown files for broken relative links
// and removed legacy references so documentation cannot silently rot.
func TestDocsIntegrity(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	forbiddenTerms := []string{
		"native v2rayA",
		"v2rayA SQLite",
		"internal/native",
		"platform_linux.go",
		"platform_darwin.go",
		"embedded_other.go",
	}
	linkRe := regexp.MustCompile(`\[[^\]]+\]\(([^)]+)\)`)

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "dist" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".md") {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		content := string(data)
		for _, term := range forbiddenTerms {
			if strings.Contains(content, term) {
				t.Errorf("%s contains removed legacy reference %q", relSlash, term)
			}
		}
		for _, m := range linkRe.FindAllStringSubmatch(content, -1) {
			target := strings.TrimSpace(m[1])
			if target == "" || strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") ||
				strings.HasPrefix(target, "#") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			targetPath, _, _ := strings.Cut(target, "#")
			resolved := filepath.Join(filepath.Dir(path), targetPath)
			if _, statErr := os.Stat(resolved); statErr != nil {
				t.Errorf("%s has broken relative link %q", relSlash, target)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk docs: %v", err)
	}
}
