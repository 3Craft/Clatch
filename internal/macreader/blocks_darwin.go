package macreader

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"clatch-gateway/internal/client"
	"clatch-gateway/internal/policy"
	"golang.org/x/sys/unix"
)

// StreamBlocks uses only the installed policy and an existing, fixed log
// interface. The unprivileged caller cannot choose a device or capture filter.
func StreamBlocks(ctx context.Context, emit func(client.BlockBatch) error) error {
	return streamBlocks(ctx, policy.DefaultConfigPath, emit)
}

func streamBlocks(ctx context.Context, config string, emit func(client.BlockBatch) error) error {
	cfg, err := policy.ReadMacOSConfig(config)
	if err != nil {
		return client.ErrLogInactive
	}
	if !cfg.LogDeniedEnabled() {
		return client.ErrLogDisabled
	}
	rules, err := readRules(ctx, cfg.Anchor)
	if err != nil {
		return err
	}
	fd, err := openLog()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	size, err := unix.IoctlGetInt(fd, unix.BIOCGBLEN)
	if err != nil || size <= 0 || size > 4<<20 {
		return client.ErrLogCapture
	}
	buf := make([]byte, size)
	if err := emit(client.BlockBatch{}); err != nil {
		return err
	}
	refresh := time.Now().Add(5 * time.Second)
	var dropped uint32
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		if time.Now().After(refresh) {
			// A watch reload can renumber the rules, or remove the anchor
			// entirely during a pause. Never fall back to unrelated PF logs.
			rules, err = readRules(ctx, cfg.Anchor)
			if err != nil {
				return err
			}
			refresh = time.Now().Add(5 * time.Second)
		}
		ready, err := unix.Poll(poll, 1000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || (ready > 0 && poll[0].Revents&unix.POLLIN == 0) {
			return client.ErrLogCapture
		}
		var batch client.BlockBatch
		started := time.Now()
		// Bound work per batch even if the interface never goes idle.
		for i := 0; ready > 0 && i < 32; i++ {
			n, err := unix.Read(fd, buf)
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if err != nil || n == 0 {
				return client.ErrLogCapture
			}
			if err = rules.decode(buf[:n], &batch); err != nil {
				return err
			}
		}
		identify(ctx, batch.Entries)
		if stats, err := syscall.BpfStats(fd); err == nil {
			batch.Dropped += stats.Drop - dropped
			dropped = stats.Drop
		}
		if err := emit(batch); err != nil {
			return err
		}
		if ready > 0 {
			time.Sleep(250*time.Millisecond - time.Since(started))
		}
	}
	return ctx.Err()
}

func openLog() (int, error) {
	iface, err := net.InterfaceByName("pflog0")
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return -1, client.ErrLogInterface
	}
	for i := 0; i < 256; i++ {
		fd, err := unix.Open("/dev/bpf"+strconv.Itoa(i), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if errors.Is(err, unix.EBUSY) {
			continue
		}
		if err != nil {
			return -1, err
		}
		if err := bindLog(fd); err != nil {
			unix.Close(fd)
			return -1, err
		}
		return fd, nil
	}
	return -1, client.ErrLogCapture
}

func bindLog(fd int) error {
	// BIOCSETIF expects a zero-filled Darwin ifreq (32 bytes).
	var req [32]byte
	copy(req[:], "pflog0")
	if err := unix.IoctlSetString(fd, unix.BIOCSETIF, string(req[:])); err != nil {
		return err
	}
	if dlt, err := unix.IoctlGetInt(fd, unix.BIOCGDLT); err != nil || dlt != unix.DLT_PFLOG {
		return client.ErrLogCapture
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCIMMEDIATE, 1); err != nil {
		return err
	}
	// Classic BSD capture filter on this descriptor only. Retain a short
	// prefix for IP options/extension headers and discard all non-blocks.
	return syscall.SetBpf(fd, []syscall.BpfInsn{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 2},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: pfDrop, Jf: 3},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 60},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: pfOut, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: pfHeader + 128},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	})
}

func readRules(ctx context.Context, anchor string) (logRules, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	main, err := exec.CommandContext(ctx, "/sbin/pfctl", "-vvsr").Output()
	if err != nil {
		return logRules{}, err
	}
	sub, err := exec.CommandContext(ctx, "/sbin/pfctl", "-a", anchor, "-vvsr").Output()
	if err != nil {
		return logRules{}, err
	}
	return parseLogRules(anchor, string(main), string(sub))
}

func parseLogRules(anchor, main, sub string) (logRules, error) {
	// if_pflog.h stores at most 15 name bytes. Check the full anchor in
	// the main ruleset too, so two anchors sharing a prefix stay distinct.
	rules := logRules{name: anchor[:min(len(anchor), 15)], labels: make(map[uint32]string)}
	var attached bool
	for line := range strings.SplitSeq(main, "\n") {
		nr, rule, ok := numberedRule(line)
		if ok && strings.HasPrefix(rule, fmt.Sprintf("anchor %q", anchor)) {
			rules.parent, attached = nr, true
		}
	}
	for line := range strings.SplitSeq(sub, "\n") {
		nr, rule, ok := numberedRule(line)
		if !ok || !strings.HasPrefix(rule, "block ") || !strings.Contains(rule, " log ") {
			continue
		}
		for _, key := range []string{"deny_lan_dns", "deny_destination", "deny_ipv6"} {
			if strings.Contains(rule, fmt.Sprintf("label %q", key)) {
				rules.labels[nr] = key
			}
		}
	}
	if !attached || len(rules.labels) == 0 {
		return logRules{}, client.ErrLogInactive
	}
	return rules, nil
}

func numberedRule(line string) (uint32, string, bool) {
	token, rule, ok := strings.Cut(strings.TrimSpace(line), " ")
	if !ok || !strings.HasPrefix(token, "@") {
		return 0, "", false
	}
	nr, err := strconv.ParseUint(token[1:], 10, 32)
	return uint32(nr), strings.TrimSpace(rule), err == nil
}
