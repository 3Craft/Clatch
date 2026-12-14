// Command clatch-desktop-helper serves one explicitly authorized Linux desktop operation.
package main

import (
	"os"

	"clatch-gateway/internal/client/linuxcli"
)

func main() {
	os.Exit(linuxcli.RunHelper(os.Args[1:], os.Stdout))
}
