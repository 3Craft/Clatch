//go:build windows && (amd64 || arm64)

package main

import (
	"log"

	"clatch-gateway/apps/desktop/internal/shell"
	"clatch-gateway/internal/client"
	"clatch-gateway/internal/client/winhost"
)

func main() {
	if err := shell.Run(client.NewWindows(winhost.New(), shell.Dispatch)); err != nil {
		log.Print(err)
	}
}
