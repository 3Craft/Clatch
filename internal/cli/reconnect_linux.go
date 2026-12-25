package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"clatch-gateway/internal/proxy"
)

func runReconnect(args []string, stdout io.Writer) (inspection, error) {
	var opts formatOptions
	fs := newFlagSet("reconnect")
	opts.bind(fs)
	path := fs.String("config", "", "path to reconnect JSON")
	apply := fs.Bool("apply", false, "shut down matching old proxy sockets on transitions")
	once := fs.Bool("once", false, "inspect current sockets and exit")
	if e := fs.Parse(args); e != nil {
		return inspection{}, usageError(e.Error())
	}
	if fs.NArg() != 0 || *path == "" || *once && *apply {
		return inspection{}, usageError("usage: clatch reconnect --config FILE [--once | --apply] [--json]")
	}
	asJSON, err := opts.resolve()
	if err != nil {
		return inspection{}, err
	}
	f, err := os.Open(*path)
	if err != nil {
		return inspection{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() > 65536 {
		return inspection{}, fmt.Errorf("expected a root-owned reconnect config, not writable by others, up to 64 KiB")
	}
	cfg, err := proxy.ParseReconnectConfig(f)
	if err != nil {
		return inspection{}, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	enc := json.NewEncoder(stdout)
	err = cfg.Reconnect(ctx, *apply, *once, func(ev proxy.ReconnectEvent) error {
		if asJSON {
			return enc.Encode(ev)
		}
		_, err := fmt.Fprintf(stdout, "%s %s -> %s apply=%t matched=%d shutdown=%d skipped=%d elapsed_ms=%d %s\n", ev.Event, ev.From, ev.To, ev.Apply, ev.Matched, ev.Shutdown, ev.Skipped, ev.ElapsedMS, ev.Problem)
		return err
	})
	return inspection{}, err
}
