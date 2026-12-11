package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"clatch-gateway/internal/engine"
	"clatch-gateway/internal/pause"
	"clatch-gateway/internal/policy"
)

const cliSchemaVersion = 1

type inspection struct {
	jsonMode bool
	value    any
	text     string
	exitCode int
}

type formatOptions struct {
	json   bool
	format string
}

type inspectionOptions struct {
	formatOptions
	config   string
	explicit bool
	strict   bool
}

type errorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Hint      string `json:"hint,omitempty"`
	Retryable bool   `json:"retryable"`
}

type jsonErrorEnvelope struct {
	OK      bool        `json:"ok"`
	Passed  bool        `json:"passed"`
	Command string      `json:"command,omitempty"`
	Error   string      `json:"error"`
	Detail  errorDetail `json:"error_detail"`
}

type usageErr struct{ msg string }

func (e usageErr) Error() string { return e.msg }
func usageError(msg string) error {
	return usageErr{msg: msg}
}

type platformErr struct {
	command  string
	required string
}

func (e platformErr) Error() string {
	return fmt.Sprintf("command %q requires %s (current host is %s/%s)", e.command, e.required, runtime.GOOS, runtime.GOARCH)
}

func unsupportedPlatformError(command string) error {
	return platformErr{command: command, required: "Linux"}
}

func unsupportedPlatformFor(command, required string) error {
	return platformErr{command: command, required: required}
}

func (f *formatOptions) bind(fs *flag.FlagSet) {
	fs.BoolVar(&f.json, "json", false, "output structured JSON")
	fs.StringVar(&f.format, "format", "", "output format: text or json")
}

func (f *formatOptions) resolve() (bool, error) {
	fmtVal := strings.ToLower(strings.TrimSpace(f.format))
	if fmtVal != "" && fmtVal != "json" && fmtVal != "text" {
		return false, usageError(fmt.Sprintf("invalid --format %q (expected text or json)", f.format))
	}
	if f.json && fmtVal == "text" {
		return false, usageError("cannot combine --json with --format text")
	}
	if f.json || fmtVal == "json" {
		return true, nil
	}
	if fmtVal == "text" {
		return false, nil
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("CLATCH_FORMAT")), "json"), nil
}

func wantJSON(args []string) bool {
	hasJSON := false
	explicitText := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		switch {
		case a == "--json" || a == "--json=true" || a == "--format=json":
			hasJSON = true
		case a == "--format=text":
			explicitText = true
		case a == "--format" && i+1 < len(args):
			i++
			switch strings.ToLower(strings.TrimSpace(args[i])) {
			case "json":
				hasJSON = true
			case "text":
				explicitText = true
			}
		}
	}
	if hasJSON {
		return true
	}
	if explicitText {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(os.Getenv("CLATCH_FORMAT")), "json")
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// splitMixedFlags separates flags (with optional values) from positional arguments regardless of ordering.
func splitMixedFlags(args []string, valued map[string]bool) (flagArgs, posArgs []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && valued[a] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return flagArgs, posArgs
}

func readOptions(command string, args []string, allowStrict bool) (inspectionOptions, error) {
	opts := inspectionOptions{config: policy.DefaultConfigPath}
	var cfgFlag, owrtFlag string
	fs := newFlagSet(command)
	opts.formatOptions.bind(fs)
	fs.StringVar(&cfgFlag, "config", "", "configuration path")
	fs.StringVar(&owrtFlag, "openwrt", "", "legacy alias for --config")
	if allowStrict {
		fs.BoolVar(&opts.strict, "strict", false, "exit 1 when not healthy")
	}
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true, "--config": true, "--openwrt": true})
	if err := fs.Parse(fArgs); err != nil {
		return opts, usageError(fmt.Sprintf("%v (see `clatch %s --help`)", err, command))
	}
	jsonMode, err := opts.formatOptions.resolve()
	if err != nil {
		return opts, err
	}
	opts.json = jsonMode
	if cfgFlag != "" && owrtFlag != "" {
		return opts, usageError(fmt.Sprintf("pass either --config or --openwrt, not both (see `clatch %s --help`)", command))
	}
	flagCfg := cfgFlag
	if flagCfg == "" {
		flagCfg = owrtFlag
	}
	if len(pos) > 1 || (len(pos) == 1 && flagCfg != "") {
		return opts, usageError(fmt.Sprintf("pass a single configuration path via argument or --config (see `clatch %s --help`)", command))
	}
	if flagCfg != "" {
		opts.config, opts.explicit = flagCfg, true
	} else if len(pos) == 1 {
		opts.config, opts.explicit = pos[0], true
	}
	return opts, nil
}

func checkReport(opts inspectionOptions, value any, text string, err error) (inspection, error) {
	if err == nil {
		return inspection{jsonMode: opts.json, value: value, text: text}, nil
	}
	detail := classifyError(err, "")
	payload := map[string]any{
		"ok":           false,
		"passed":       false,
		"config":       opts.config,
		"error":        err.Error(),
		"error_detail": detail,
	}
	return inspection{jsonMode: opts.json, value: payload, text: text, exitCode: 1}, err
}

func classifyError(err error, topic string) errorDetail {
	if err == nil {
		return errorDetail{}
	}
	msg := err.Error()
	var ue usageErr
	if errors.As(err, &ue) {
		hint := ""
		if topic != "" {
			hint = fmt.Sprintf("Run `clatch %s --help` for usage.", topic)
		}
		return errorDetail{Code: "INVALID_ARGUMENTS", Message: msg, Hint: hint}
	}
	var pe platformErr
	if errors.As(err, &pe) {
		return errorDetail{
			Code:    "UNSUPPORTED_PLATFORM",
			Message: msg,
			Hint:    fmt.Sprintf("Available offline on %s: config check, nft render, pf render, explain, init, schema, completion, doctor, upgrade, version, help.", runtime.GOOS),
		}
	}
	var eup engine.ErrUnsupportedPlatform
	if errors.As(err, &eup) {
		return errorDetail{
			Code:    "UNSUPPORTED_PLATFORM",
			Message: fmt.Sprintf("command %q requires %s (current host is %s/%s)", eup.Command, eup.Required, runtime.GOOS, runtime.GOARCH),
			Hint:    fmt.Sprintf("Available offline on %s: config check, nft render, pf render, explain, init, schema, completion, doctor, upgrade, version, help.", runtime.GOOS),
		}
	}
	if errors.Is(err, pause.ErrPaused) {
		return errorDetail{Code: "GUARD_PAUSED", Message: msg, Hint: "Run `clatch resume` to re-enable guard protection."}
	}
	if errors.Is(err, os.ErrPermission) ||
		strings.Contains(msg, "root privileges are required") ||
		strings.Contains(msg, "root is required") ||
		strings.Contains(msg, "requires root") {
		hint := "Re-run with sudo or root privileges."
		if runtime.GOOS == "windows" {
			hint = "Run the command from an elevated PowerShell or Command Prompt."
		}
		return errorDetail{Code: "PERMISSION_DENIED", Message: msg, Hint: hint}
	}
	if errors.Is(err, os.ErrNotExist) || strings.Contains(msg, "not found") {
		return errorDetail{Code: "NOT_FOUND", Message: msg}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(msg), "timed out") || strings.Contains(strings.ToLower(msg), "timeout") {
		return errorDetail{Code: "TIMEOUT", Message: msg, Retryable: true}
	}
	if strings.Contains(msg, "unknown field") || strings.Contains(msg, "trailing JSON") || strings.Contains(msg, "invalid character") {
		return errorDetail{Code: "INVALID_CONFIG_SCHEMA", Message: msg, Hint: "Run `clatch schema --list` to inspect valid JSON schemas."}
	}
	return errorDetail{Code: "OPERATION_FAILED", Message: msg}
}

func detectConfigFileMode(path string) policy.Mode {
	return policy.DetectConfigMode(path)
}

const (
	modeSingleArm = policy.ModeSingleArm
	modeRouted    = policy.ModeRouted
	modeMacOS     = policy.ModeMacOS
)

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func writeNextSteps(b *strings.Builder, steps []string) {
	if len(steps) == 0 {
		return
	}
	b.WriteString("Next steps:\n")
	for _, s := range steps {
		b.WriteString("  ")
		b.WriteString(s)
		b.WriteByte('\n')
	}
}

func encodeJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func parseFormatOnly(name string, args []string) (bool, []string, error) {
	var fmtOpts formatOptions
	fs := newFlagSet(name)
	fmtOpts.bind(fs)
	fArgs, pos := splitMixedFlags(args, map[string]bool{"--format": true})
	if err := fs.Parse(fArgs); err != nil {
		return false, nil, usageError(err.Error())
	}
	jm, err := fmtOpts.resolve()
	return jm, pos, err
}

func addCSVFlag(fs *flag.FlagSet, name, usage string, dst *[]string) {
	fs.Func(name, usage, func(v string) error {
		for item := range strings.SplitSeq(v, ",") {
			if s := strings.TrimSpace(item); s != "" {
				*dst = append(*dst, s)
			}
		}
		return nil
	})
}
