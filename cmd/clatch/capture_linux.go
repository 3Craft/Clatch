//go:build linux

package main

import (
	"fmt"
	"strconv"

	"clatch-gateway/internal/capture"
	"clatch-gateway/internal/openwrt"
)

func runCapture(args []string) (any, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	switch args[0] {
	case "stop":
		pos, asJSON, err := splitSimpleFlags("tproxy stop", args[1:])
		if err != nil || len(pos) != 0 {
			if err != nil {
				return nil, err
			}
			return nil, errUsage
		}
		target, err := resolveGatewayTarget("", false, "")
		if err != nil {
			return nil, err
		}
		if target.Mode == modeOpenWrt {
			if err := openwrt.StopTPROXY(); err != nil {
				return nil, err
			}
			res := inspection{value: map[string]any{"state": "stopped"}}
			if !asJSON {
				res.text = "TPROXY capture stopped (WAN egress guard remains active)\n"
			}
			return res, nil
		}
		return nil, capture.StopTPROXY()
	case "start":
		pos, asJSON, err := splitSimpleFlags("tproxy start", args[1:])
		if err != nil || (len(pos) != 1 && len(pos) != 2) {
			if err != nil {
				return nil, err
			}
			return nil, errUsage
		}
		var port uint64
		if len(pos) == 2 {
			port, err = strconv.ParseUint(pos[1], 10, 16)
			if err != nil || port < 1024 {
				return nil, errUsage
			}
		}
		if detectConfigFileMode(pos[0]) == modeOpenWrt {
			if port < 1024 {
				return nil, usageError("TPROXY start requires a port >= 1024")
			}
			if err := openwrt.StartTPROXY(pos[0], uint16(port)); err != nil {
				return nil, err
			}
			res := inspection{value: map[string]any{"state": "started", "config": pos[0], "port": uint16(port)}}
			if !asJSON {
				res.text = fmt.Sprintf("TPROXY capture started on port %d (%s)\n", port, pos[0])
			}
			return res, nil
		}
		return capture.StartTPROXY(pos[0], uint16(port))
	}
	return nil, errUsage
}

func runManagedTUN(args []string) (any, error) {
	if len(args) == 1 && args[0] == "stop" {
		return nil, capture.StopManagedTUN()
	}
	if len(args) == 2 && args[0] == "start" {
		return capture.StartManagedTUN(args[1])
	}
	return nil, errUsage
}
