// Command clatch-reader handles the local socket supplied by launchd.
// The root job only accepts the UID from its system-owned job definition.
// The installer checks the new socket using the unprivileged client mode.
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"clatch-gateway/internal/client/maccli"
	"clatch-gateway/internal/macreader"
)

var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	if os.Geteuid() != 0 {
		if len(os.Args) == 2 && os.Args[1] == "--version" {
			fmt.Println(version)
			return 0
		}
		if len(os.Args) == 2 && os.Args[1] == "--check" && maccli.CheckReader(context.Background()) == nil {
			return 0
		}
		if len(os.Args) == 3 && os.Args[1] == "--check-stale" && maccli.ReaderSocketStale(context.Background(), os.Args[2]) {
			return 0
		}
		return 1
	}
	if len(os.Args) != 2 {
		return 1
	}
	uid, err := strconv.ParseUint(os.Args[1], 10, 32)
	if err != nil || uid == 0 {
		return 1
	}
	if err := maccli.ServeReader(os.Stdin, uint32(uid), macreader.Read, macreader.StreamBlocks); err != nil {
		return 1
	}
	return 0
}
