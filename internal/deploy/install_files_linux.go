//go:build linux

package deploy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func (p *installPlan) addNew(path string, data []byte, mode os.FileMode) error {
	state, err := readFile(path)
	if err != nil {
		return err
	}
	if state.Exists {
		return fmt.Errorf("refusing to replace existing local file %s", path)
	}
	p.Changes = append(p.Changes, change{Path: path, Before: state, After: fileState{Exists: true, Mode: mode, Data: data}})
	return nil
}

func (p *installPlan) renderInstall() error {
	config, err := json.Marshal(p.Config)
	if err != nil {
		return err
	}
	gate := binaryPath + " guard ensure " + configPath + " " + p.Config.Interface
	netUnit := strings.ReplaceAll(p.Config.Interface, "-", `\x2d`)
	device := "sys-subsystem-net-devices-" + netUnit + ".device"
	networkServices := "networking.service"
	if p.NetworkStack == "systemd-networkd" {
		networkServices = "systemd-networkd.service"
	}
	unit := fmt.Sprintf(`[Unit]
Description=Clatch independent nftables and TCX egress guard
DefaultDependencies=no
Requires=%[1]s
After=local-fs.target systemd-sysctl.service systemd-modules-load.service %[1]s
Wants=network-pre.target
Before=network-pre.target %[4]s nftables.service %[2]s shutdown.target
Conflicts=shutdown.target
[Service]
Type=oneshot
RemainAfterExit=yes
LimitMEMLOCK=infinity
ExecStart=%[3]s
ExecReload=%[3]s
TimeoutStartSec=90
[Install]
WantedBy=sysinit.target
`, device, p.Service, gate, networkServices)
	dependencies := "[Unit]\nRequires=" + GuardUnit + "\nAfter=" + GuardUnit + "\n"
	backend := dependencies + "[Service]\nExecStartPre=+" + gate + "\n"
	if p.Config.Proxy != nil {
		kind, port := "tproxy", " "+strconv.Itoa(int(p.Port))
		if p.Config.IsTUN() {
			kind, port = "managed-tun", ""
		}
		backend += "ExecStartPre=+" + binaryPath + " " + kind + " start " + configPath + port + "\n"
		backend += "ExecStopPost=+" + binaryPath + " " + kind + " stop\n"
		if p.Config.Proxy.Kind == "xray-core" {
			backend += "UnsetEnvironment=XRAY_LOCATION_CONFDIR XRAY_LOCATION_CONFIG\n"
		}
	}
	// Preserve the baseline nftables loader and reinstall the Clatch table
	// after it. Attached TCX remains in force during a ruleset replacement.
	nft := dependencies + "[Service]\nExecStartPost=+" + gate + "\nExecReload=\nExecReload=+" + gate + "\nExecStop=\n"
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{configPath, append(config, '\n'), 0600},
		{"/usr/local/bin/ping", wrapper("diagnostic ping " + configPath), 0755},
		{"/usr/local/bin/traceroute", wrapper("diagnostic traceroute " + configPath), 0755},
		{defaultSysctl, []byte(strings.Join(p.sysctlKeys(), "=0\n") + "=0\n"), 0644},
		{filepath.Join("/etc/systemd/system", GuardUnit), []byte(unit), 0644},
		{installDropIn("nftables.service"), []byte(nft), 0644},
		{installDropIn(p.Service), []byte(backend), 0644},
	}
	if p.NetworkStack == "systemd-networkd" {
		files = append(files, struct {
			path string
			data []byte
			mode os.FileMode
		}{installDropIn("systemd-networkd.service"), []byte(dependencies), 0644})
	} else {
		files = append(files,
			struct {
				path string
				data []byte
				mode os.FileMode
			}{installDropIn("networking.service"), []byte(dependencies), 0644},
			struct {
				path string
				data []byte
				mode os.FileMode
			}{installDropIn("ifup@" + netUnit + ".service"), []byte(dependencies), 0644},
		)
	}
	for _, file := range files {
		if err := p.addNew(file.path, file.data, file.mode); err != nil {
			return err
		}
	}
	if p.NetworkStack == "ifupdown" {
		interfaces, err := readFile(interfacesPath)
		if err != nil {
			return err
		}
		updated, err := gatedInterfaces(string(interfaces.Data), p.Profile, gate, interfacesPath)
		if err != nil {
			return err
		}
		p.Changes = append(p.Changes, change{interfacesPath, interfaces, fileState{Exists: true, Mode: interfaces.Mode, Data: []byte(updated)}})
	}
	if p.Config.IsNative() {
		return p.nativeFiles()
	}
	return nil
}

func (p *installPlan) nativeFiles() error {
	const environment = "/etc/default/v2raya"
	if err := p.addNew(hookPath, wrapper("native hook"), 0755); err != nil {
		return err
	}
	if err := p.addNew("/usr/local/sbin/gateway-whitelist", wrapper("whitelist"), 0755); err != nil {
		return err
	}
	before, err := readFile(environment)
	if err != nil {
		return err
	}
	text := string(before.Data)
	if regexp.MustCompile(`(?m)^\s*(export\s+)?V2RAYA_TRANSPARENT_HOOK\s*=`).MatchString(text) {
		return fmt.Errorf("existing native manager hook requires review at %s", environment)
	}
	mode := before.Mode
	if !before.Exists {
		mode = 0600
	}
	text = strings.TrimRight(text, "\n") + "\nV2RAYA_TRANSPARENT_HOOK=" + hookPath + "\n"
	p.Changes = append(p.Changes, change{environment, before, fileState{Exists: true, Mode: mode, Data: []byte(text)}})
	return nil
}

func (p installPlan) sysctlKeys() []string {
	return sysctlKeysFor(p.Config.Interface, p.Config.IsTUN())
}
