package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// NewVergeClient is limited to the current account's private Clash Verge
// service socket. Pin the peer PID even across HTTP reconnects. Never use a
// path from a profile, a TCP fallback, ambient credentials or redirects.
func NewVergeClient(ctx context.Context) (*MihomoRuntimeClient, int, error) {
	uid := os.Geteuid()
	path := "/private/var/run/clash-verge-service/users/" + strconv.Itoa(uid) + "/verge-mihomo.sock"
	info, err := os.Lstat(path)
	if uid == 0 || err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(uid) {
		return nil, 0, errors.New("no private Clash Verge socket")
	}
	return connectVerge(ctx, path, uint32(uid))
}

func connectVerge(ctx context.Context, path string, uid uint32) (*MihomoRuntimeClient, int, error) {
	const timeout = 300 * time.Millisecond
	dial := func(ctx context.Context) (net.Conn, int, error) {
		conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", path)
		if err != nil {
			return nil, 0, err
		}
		raw, err := conn.(*net.UnixConn).SyscallConn()
		var pid int
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
				if e == nil && (cred.Uid == 0 || cred.Uid == uid) {
					pid, _ = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
				}
			})
		}
		if err != nil || pid <= 1 {
			conn.Close()
			return nil, 0, errors.New("unverified Clash Verge peer")
		}
		return conn, pid, nil
	}
	conn, pid, err := dial(ctx)
	if err != nil {
		return nil, 0, err
	}
	conn.Close()
	transport := &http.Transport{
		IdleConnTimeout: 2 * time.Second,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, peer, err := dial(ctx)
			if err == nil && pid != peer {
				c.Close()
				return nil, errors.New("Clash Verge restarted")
			}
			return c, err
		},
	}
	return &MihomoRuntimeClient{
		baseURL: "http://localhost", timeout: timeout,
		httpClient: &http.Client{Transport: transport, Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, pid, nil
}

// ProxyTypes maps chain entries to concrete adapters, including renamed DIRECTs.
func (c *MihomoRuntimeClient) ProxyTypes(ctx context.Context) (map[string]string, error) {
	body, status, err := c.doWithRetry(ctx, http.MethodGet, "/proxies")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, classifyHTTPStatus(status)
	}
	var result struct {
		Proxies map[string]struct{ Type string }
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}
	types := make(map[string]string, len(result.Proxies))
	for name, p := range result.Proxies {
		types[name] = p.Type
	}
	return types, nil
}
