package main

import (
	"log"

	"clatch-gateway/apps/desktop/internal/shell"
	"clatch-gateway/internal/client"
	"clatch-gateway/internal/client/maccli"
)

func main() {
	if err := shell.Run(client.NewMac(maccli.New(), shell.Dispatch)); err != nil {
		log.Print(err)
	}
}
