package main

import (
	"os"
	"path/filepath"

	"clatch-gateway/internal/bootstrap"
	"clatch-gateway/internal/cli"
)

// Keep the linker symbols stable for existing release builds.
var (
	version   = "dev"
	commit    = ""
	buildTime = ""
)

func main() {
	command := cli.Command{
		Build:  cli.BuildInfo{Version: version, Commit: commit, BuildTime: buildTime},
		Engine: bootstrap.NewEngine(),
	}
	os.Exit(command.Run(arguments(os.Args), os.Stdout, os.Stderr))
}

func arguments(argv []string) []string {
	args := argv[1:]
	if filepath.Base(argv[0]) == "guardctl" {
		return append([]string{"bpf"}, args...)
	}
	return args
}
