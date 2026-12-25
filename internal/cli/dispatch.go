// Package cli parses Clatch arguments and renders text and JSON results.
package cli

import (
	"fmt"
	"io"
	"strings"

	"clatch-gateway/internal/engine"
)

// Command carries the dependencies for one command invocation.
type Command struct {
	Build  BuildInfo
	Engine *engine.Engine
}

// Run processes arguments without argv[0] and returns the CLI exit code.
// A nil Engine provides an empty platform driver registry.
func (c Command) Run(args []string, stdout, stderr io.Writer) int {
	if c.Engine == nil {
		c.Engine = engine.New(nil)
	}
	if len(args) > 0 && args[0] == "diagnostic" {
		if handled, code := tryRunDiagnostic(args[1:], stdout, stderr); handled {
			return code
		}
		return emitResult(inspection{jsonMode: wantJSON(args)}, unsupportedPlatformError("diagnostic"), "diagnostic", stdout, stderr)
	}
	if len(args) > 0 && args[0] == "__complete" {
		_, _ = io.WriteString(stdout, runDynamicComplete(args[1:]))
		return 0
	}
	if len(args) == 0 {
		_, _ = io.WriteString(stdout, renderRootHelp())
		return 0
	}
	if args[0] == "-v" || args[0] == "-V" || args[0] == "--version" {
		rep, err := c.runVersion(args[1:])
		return emitResult(rep, err, "version", stdout, stderr)
	}
	if args[0] == "-h" || args[0] == "--help" {
		_, _ = io.WriteString(stdout, renderRootHelp())
		return 0
	}
	if args[0] == "help" {
		rep, err := c.runHelp(args[1:])
		return emitResult(rep, err, "help", stdout, stderr)
	}
	if hasHelpFlag(args) {
		topic := topicFor(args)
		_, _ = io.WriteString(stdout, commandHelp(topic))
		return 0
	}

	cmd, rest := args[0], args[1:]
	topic := topicFor(args)
	var (
		rep inspection
		err error
	)
	switch cmd {
	case "version":
		rep, err = c.runVersion(rest)
	case "schema":
		rep, err = runSchema(rest)
	case "completion":
		rep, err = runCompletion(rest)
	case "init":
		rep, err = runInit(rest)
	case "config":
		rep, err = runConfig(rest)
	case "explain":
		rep, err = c.runExplain(rest)
	case "doctor":
		rep, err = runDoctor(rest)
	case "upgrade":
		rep, err = c.runUpgrade(rest)
	case "nft":
		rep, err = runNFT(rest)
	case "pf":
		rep, err = runPF(rest, stdout, stderr)
	case "windows":
		rep, err = runWindowsGuard(rest)
	case "health":
		rep, err = c.runHealth(rest)
	case "status":
		rep, err = c.runStatus(rest)
	case "stats":
		rep, err = c.runStats(rest)
	case "guard":
		rep, err = c.runGuard(rest)
	case "reload":
		rep, err = c.runReload(rest)
	case "pause":
		rep, err = c.runPause(rest)
	case "resume":
		rep, err = c.runResume(rest)
	case "uninstall":
		rep, err = c.runUninstall(rest)
	case "reconnect":
		rep, err = runReconnect(rest, stdout)
	case "watch":
		rep, err = c.runWatch(rest, stdout)
	case "handoff":
		rep, err = runHandoff(rest, stdout)
	case "whitelist":
		rep, err = c.runWhitelist(rest)
	case "install":
		rep, err = runInstall(rest)
	case "policy", "bpf", "tproxy", "managed-tun":
		rep, err = runLinuxLowLevel(cmd, rest)
	default:
		err = usageError(fmt.Sprintf("unknown command %q (run `clatch --help`)", cmd))
		rep.jsonMode = wantJSON(args)
	}
	if err != nil && !rep.jsonMode && wantJSON(args) {
		rep.jsonMode = true
	}
	return emitResult(rep, err, topic, stdout, stderr)
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func emitResult(rep inspection, err error, topic string, stdout, stderr io.Writer) int {
	if err == nil {
		if rep.jsonMode {
			if rep.value != nil {
				_ = encodeJSON(stdout, rep.value)
			}
		} else if rep.text != "" {
			_, _ = io.WriteString(stdout, rep.text)
		}
		return rep.exitCode
	}
	detail := classifyError(err, topic)
	code := 1
	if detail.Code == "INVALID_ARGUMENTS" {
		code = 2
	}
	if rep.exitCode != 0 {
		code = rep.exitCode
	}
	if rep.jsonMode {
		if rep.value != nil {
			_ = encodeJSON(stdout, rep.value)
		} else {
			_ = encodeJSON(stdout, jsonErrorEnvelope{
				OK: false, Passed: false, Command: topic, Error: err.Error(), Detail: detail,
			})
		}
		if detail.Code != "INVALID_ARGUMENTS" && detail.Code != "UNSUPPORTED_PLATFORM" {
			fmt.Fprintln(stderr, err.Error())
		}
		return code
	}
	if rep.text != "" {
		_, _ = io.WriteString(stdout, rep.text)
	}
	fmt.Fprintln(stderr, err.Error())
	if detail.Hint != "" && !strings.Contains(err.Error(), detail.Hint) {
		fmt.Fprintln(stderr, detail.Hint)
	}
	return code
}
