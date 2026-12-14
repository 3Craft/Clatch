//go:build linux && !android && (amd64 || arm64)

package main

import (
	"log"
	"os"

	"clatch-gateway/apps/desktop/internal/shell"
	"clatch-gateway/internal/client"
	"clatch-gateway/internal/client/linuxcli"
)

func main() {
	if os.Geteuid() == 0 {
		log.Fatal("Run the Clatch desktop as a regular user. Approve individual gateway actions when prompted.")
	}
	if err := shell.Run(client.NewLinux(linuxcli.New(), shell.Dispatch)); err != nil {
		log.Print(err)
	}
}
