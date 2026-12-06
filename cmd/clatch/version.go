package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"

	"clatch-gateway/internal/guard"
)

// Build metadata injected via -ldflags at release time.
var (
	version   = "dev"
	commit    = ""
	buildTime = ""
)

type versionInfo struct {
	Version          string `json:"version"`
	Commit           string `json:"commit,omitempty"`
	Dirty            bool   `json:"dirty,omitempty"`
	BuildTime        string `json:"build_time,omitempty"`
	GoVersion        string `json:"go_version"`
	GOOS             string `json:"goos"`
	GOARCH           string `json:"goarch"`
	EmbeddedBPF      bool   `json:"embedded_bpf"`
	CLISchemaVersion int    `json:"cli_schema_version"`
}

func currentVersion() versionInfo {
	rev := commit
	built := buildTime
	dirty := false

	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range bi.Settings {
			switch setting.Key {
			case "vcs.revision":
				if rev == "" && setting.Value != "" {
					if len(setting.Value) > 7 {
						rev = setting.Value[:7]
					} else {
						rev = setting.Value
					}
				}
			case "vcs.time":
				if built == "" && setting.Value != "" {
					built = setting.Value
				}
			case "vcs.modified":
				if setting.Value == "true" {
					dirty = true
				}
			}
		}
	}

	return versionInfo{
		Version:          version,
		Commit:           rev,
		Dirty:            dirty,
		BuildTime:        built,
		GoVersion:        runtime.Version(),
		GOOS:             runtime.GOOS,
		GOARCH:           runtime.GOARCH,
		EmbeddedBPF:      guard.EmbeddedBPF(),
		CLISchemaVersion: 1,
	}
}

func runVersion(args []string) (any, error) {
	var options formatOptions
	var short bool
	flags := options.flags("version")
	flags.BoolVar(&short, "short", false, "print only the concise version string")
	if err := flags.Parse(args); err != nil {
		return nil, usageError("%v", err)
	}
	if flags.NArg() != 0 {
		return nil, usageError("unexpected arguments")
	}
	if err := options.resolveFormat(flags); err != nil {
		return nil, err
	}
	info := currentVersion()
	result := inspection{value: info}
	if !options.json {
		if short {
			result.text = info.short() + "\n"
		} else {
			result.text = info.text()
		}
	}
	return result, nil
}

func (v versionInfo) short() string {
	out := v.Version
	if v.Commit != "" && !strings.Contains(out, v.Commit) {
		out += "+" + v.Commit
	}
	if v.Dirty {
		out += "-dirty"
	}
	return out
}

func (v versionInfo) text() string {
	var out strings.Builder
	ver := v.Version
	if v.Commit != "" {
		rev := v.Commit
		if v.Dirty {
			rev += "-dirty"
		}
		ver += " (" + rev + ")"
	} else if v.Dirty {
		ver += " (dirty)"
	}
	fmt.Fprintf(&out, "Clatch %s (%s/%s, %s)\n", ver, v.GOOS, v.GOARCH, v.GoVersion)
	if v.BuildTime != "" {
		fmt.Fprintf(&out, "Built          %s\n", v.BuildTime)
	}
	bpfState := "external"
	if v.EmbeddedBPF {
		bpfState = "embedded"
	} else if v.GOOS == "darwin" {
		bpfState = "unavailable (macOS PF host guard & offline verifier)"
	} else if v.GOOS != "linux" {
		bpfState = "unavailable (offline verifier build)"
	}
	fmt.Fprintf(&out, "BPF object     %s\n", bpfState)
	fmt.Fprintf(&out, "CLI schema     v%d\n", v.CLISchemaVersion)
	return out.String()
}
