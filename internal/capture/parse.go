package capture

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"clatch-gateway/internal/firewall"
	"clatch-gateway/internal/policy"
)

type mode struct {
	table       string
	priority    string
	routeDevice string
	statePath   string
	local       bool
}

type state struct {
	Config    string `json:"config"`
	Port      uint16 `json:"port,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Ifindex   uint32 `json:"ifindex,omitempty"`
	Interface string `json:"interface,omitempty"`
}

type reserved struct {
	routes int
	rules  int
	nft    bool
}

func (capture mode) validateState(owner state) error {
	validTUNMode := owner.Mode == "managed-tun" || owner.Mode == "mihomo-managed-tun"
	if !filepath.IsAbs(owner.Config) || capture.local && (owner.Port < 1024 || owner.Mode != "") ||
		!capture.local && (!validTUNMode || owner.Ifindex == 0 || owner.Port != 0 ||
			!policy.ValidInterface(owner.Interface)) {
		return fmt.Errorf("invalid TPROXY ownership record")
	}
	return nil
}

func (capture mode) routeArgs(command string) []string {
	args := []string{"-4", "route", command}
	if capture.local {
		args = append(args, "local", "0.0.0.0/0")
	} else {
		args = append(args, "default")
	}
	return append(args, "dev", capture.routeDevice, "table", capture.priority)
}

func (capture mode) parseRoutesJSON(data []byte, resources *reserved) error {
	var routes []struct {
		Type  string          `json:"type"`
		Dst   string          `json:"dst"`
		Dev   string          `json:"dev"`
		Table json.RawMessage `json:"table"`
	}
	if err := json.Unmarshal(data, &routes); err != nil {
		return err
	}
	for _, route := range routes {
		if strings.Trim(string(route.Table), "\"") != capture.priority {
			continue
		}
		expectedType := ""
		if capture.local {
			expectedType = "local"
		}
		if resources.routes != 0 || route.Type != expectedType || route.Dev != capture.routeDevice ||
			route.Dst != "default" && route.Dst != "0.0.0.0/0" {
			return fmt.Errorf("reserved TPROXY routing table contains an unrecognized route")
		}
		resources.routes++
	}
	return nil
}

func (capture mode) parseRulesJSON(data []byte, resources *reserved) error {
	var rules []struct {
		Priority int             `json:"priority"`
		Src      string          `json:"src"`
		Mark     string          `json:"fwmark"`
		Mask     string          `json:"fwmask"`
		Table    json.RawMessage `json:"table"`
	}
	if err := json.Unmarshal(data, &rules); err != nil {
		return err
	}
	for _, rule := range rules {
		if strconv.Itoa(rule.Priority) != capture.priority {
			continue
		}
		if resources.rules != 0 || rule.Src != "all" || rule.Mark != firewall.CaptureMark || rule.Mask != firewall.CaptureMarkMask ||
			strings.Trim(string(rule.Table), "\"") != capture.priority {
			return fmt.Errorf("reserved TPROXY rule priority is occupied")
		}
		resources.rules++
	}
	return nil
}
