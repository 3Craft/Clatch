# Clatch

- Run `make verify` after edits (`go test ./...` on macOS skips `*_linux.go`).
- Keep egress fail-closed; use `clatch pause`/`resume` instead of bypassing nftables/TCX/PF.
- Any change under `bpf/` requires rebuilding the eBPF object (`make bpf` or `make bpf-container`).
- Live kernel paths (TCX, nftables, pfctl, netifd, conntrack, macOS PF kernel) cannot be proven offline; note them if touched.
- Use `clatch help --json` and `clatch schema` instead of guessing CLI or schema contracts.
