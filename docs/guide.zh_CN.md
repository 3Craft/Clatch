# Clatch 安装与运维指南

[项目首页](../README.zh_CN.md) · [English guide](guide.md)

**安装**　[运行要求](#requirements) · [Linux 网关](#linux) · [OpenWrt 路由器](#openwrt) · [macOS 主机](#macos) · [Windows 主机](#windows)

**运维**　[状态与诊断](#operations) · [健康探测](#health) · [直连白名单](#whitelist) · [升级与卸载](#upgrade)

**参考**　[命令行接口](#cli) · [从源码构建](#build) · [验证](#verification)

Clatch 为 Linux 代理网关（systemd 和 OpenWrt）及 macOS 主机提供出口防护，默认阻断未经允许的直连流量。
在 Linux 上，`nftables` 和固定在内核中的 TCX eBPF 出站程序分别检查直连目的地址。即使进程退出或 `nftables` 重载，内核仍会执行防护策略。
在 macOS 上，Clatch 使用专用 PF 锚点 `com.clatch.guard` 保护 IPv4 出站流量，自动跟踪代理的 `utun` 接口，并支持定时回滚。

```text
局域网客户端 ─▶ 代理（TPROXY / TUN）─▶ nftables 防护 ─▶ TCX eBPF 出站检查 ─▶ WAN
                                      │                │
                                      │                └─ 内核独立进行最长前缀匹配（LPM），默认阻断
                                      └─ 丢弃未经允许的直连流量
```

Clatch 使用 Go 管理配置、内核状态和运维操作，使用 C 编写 eBPF 数据包分类器。项目源码采用 GPL-2.0-only 许可证，依赖项沿用各自的上游许可证。

<a id="requirements"></a>

## 运行要求

- **Linux 内核**需要 6.6 或更高版本，支持固定 TCX eBPF 程序，并提供 `bpffs` 文件系统。
- **Linux 主机工具**包括 `nft`、`ip`、`tc` 和 `sysctl`。使用可选的 `clatch health --conntrack` 检查时，还需安装 `conntrack`。
- **Linux systemd 网关**（如 Debian 13+、Ubuntu 24.04+/26.04+）需要通过 `ifupdown`（`/etc/network/interfaces`）或 `systemd-networkd` / Netplan 配置静态 IPv4，并安装 `systemd`、`ping` 和 `traceroute`。代理后端可选 `xray-core`、`v2ray-core`、`mihomo`（TPROXY/TUN）、`sing-box`（TPROXY/TUN），或遵循 `SO_MARK=128` 约定的 `generic` 后端（TPROXY/TUN）。托管 TUN 后端使用 `clatch-tun` 接口。
- **OpenWrt 路由器**需要 25.12 或更高版本，以及 `netifd`、`firewall4`、`ip-full` 和 `tc-tiny`。如需接管局域网流量，还可安装 `kmod-nft-tproxy`。
- **macOS 主机防护与离线验证**可使用原生二进制文件 `clatch-darwin-arm64` 或 `clatch-darwin-amd64`，也可运行 `make` 在本机构建。PF 主机防护支持 `init macos`、`install`、`status`、`guard verify`、`explain --live`、`reload`、`watch`、`pf render/launchd/log`、`stats`、`health`、`whitelist`、`upgrade` 和 `uninstall`。也可使用 `config check`、`nft render`、`explain`、`schema` 和 `doctor` 离线检查 Linux 和 OpenWrt 配置或生成规则。仅适用于 Linux 的 TCX/nftables 命令会提示所需平台。
- **公网出口仅支持 IPv4**，Clatch 会阻断公网 IPv6 出站流量。

可在目标主机上运行 `clatch doctor`，一次检查各项运行要求。

<a id="linux"></a>

## 快速上手（Linux systemd 网关）

先用 `ifupdown` 或 `systemd-networkd` 为接口配置静态 IPv4，并准备好代理服务。

```sh
# 1. 生成初始安装配置和策略文件（Linux 上会自动检测本地 IPv4 网段）
./clatch-linux-amd64 init profile --backend xray-core --output /root/gateway-profile.json
./clatch-linux-amd64 init policy --output /root/gateway-policy.json

# 2. 编辑这两个文件，填入代理路径和允许直连的 CIDR 网段，再检查安装条件
./clatch-linux-amd64 doctor --profile /root/gateway-profile.json

# 3. 预览安装计划，此步不会写入任何更改
./clatch-linux-amd64 install plan /root/gateway-profile.json

# 4. 指定持久保留的本地备份目录并执行安装，同时启动 10 分钟回滚计时器
./clatch-linux-amd64 install apply /root/gateway-profile.json /root/clatch-install

# 5. 验证防护规则已生效，并检查 DNS 和 HTTPS 连通性，通过后再确认安装
clatch guard verify
clatch health
clatch install confirm
```

`deploy/debian/` 中提供了各后端的配置示例。

- [standalone.example.json](../deploy/debian/standalone.example.json)（Xray TPROXY）
- [mihomo-tun.example.json](../deploy/debian/mihomo-tun.example.json)（Mihomo 托管 TUN，`device: clatch-tun`）
- [singbox-tproxy.example.json](../deploy/debian/singbox-tproxy.example.json)（sing-box TPROXY，`default_mark: 128`）
- [singbox-tun.example.json](../deploy/debian/singbox-tun.example.json)（sing-box 托管 TUN，`interface_name: clatch-tun`）
- [generic-tproxy.example.json](../deploy/debian/generic-tproxy.example.json)（通用 TPROXY 后端，使用 `tproxy_port` 和 `SO_MARK=128`）
- [policy.example.json](../deploy/debian/policy.example.json)（独立的 CIDR 策略文件）
- [health.example.json](../deploy/debian/health.example.json)（健康检查默认配置）

如果代理服务原先已停止，`install apply` 会保留其停止状态。请先启动代理并验证 DNS，再确认安装。即使已确认安装，仍可手动回滚。

```sh
/root/clatch-install/clatch-recover install rollback /root/clatch-install
```

<a id="upgrade"></a>

### 升级与卸载

```sh
# 检查 GitHub 上的最新发行版，或执行带 SHA-256 校验和自动回滚的升级
clatch upgrade --check
clatch upgrade
clatch upgrade --to v0.1.3 --proxy socks5://127.0.0.1:1080
clatch upgrade --from /tmp/clatch-linux-amd64

# 先预览卸载操作，再用 --yes 执行卸载；如需保留配置，添加 --keep-config
clatch uninstall
clatch uninstall --yes
clatch uninstall --keep-config --yes
```

<a id="operations"></a>

## 状态检查、诊断与日常运维

运维命令默认读取 `/etc/clatch/config.json`，可用 `--config` 指定其他配置文件。默认输出便于阅读的文本。要获取结构化 JSON，可添加 `--json` 或设置环境变量 `CLATCH_FORMAT=json`。

```sh
clatch status                       # 查看本机服务、出口防护、策略、隧道的状态以及待处理操作
clatch doctor                       # 检查主机和配置是否就绪，检查过程不会修改系统
clatch guard verify                 # 核验当前生效的 nftables 规则集和已固定的 TCX 程序
clatch config check                 # 检查 config.json 及直连策略条目是否在容量上限内
clatch explain 1.1.1.1 --live       # 解释当前规则为何允许直连该 IP 或将其阻断
clatch stats                        # 查看 TCX 放行和丢弃的数据包计数
clatch health                       # 探测 UDP/TCP DNS，以及直连和经代理的 HTTPS
clatch pause                        # 暂停防护 15 分钟，到期自动恢复，重启也会恢复
clatch pause --for 1h --reason "debug"
clatch pause --until-resume --persist --stop-capture
clatch resume                       # 立即恢复防护，同时恢复已暂停的流量接管
```

在 Linux systemd 网关、OpenWrt 路由器和 macOS 主机上，`clatch pause` 用法相同，暂停期间仍保留 `systemd` 的服务依赖、UCI 的 `netifd` 协议配置和 `launchd` 的监控循环。默认仅暂停出口防护 15 分钟。暂停状态只保存在临时运行时目录，重启后恢复默认阻断。用 `--for <duration>` 可调整自动恢复前的等待时间，`--until-resume` 可暂停至手动恢复，`--persist` 可在重启后保留暂停状态。加上 `--stop-capture` 还会暂停 Clatch 管理的 TPROXY/TUN 流量接管，执行 `clatch resume` 时一并恢复。

<a id="health"></a>

### 健康探测（`health.json`）

`clatch health` 从与 `config.json` 同目录的 `health.json`（如 `/etc/clatch/health.json`）读取默认值。命令行显式传入的参数优先。

```json
{
  "expected_exits": ["203.0.113.10"],
  "conntrack": true,
  "direct_url": "https://www.baidu.com/",
  "proxy_url": "https://ip.fm/myip",
  "dns_probes": [
    {"domain": "www.baidu.com", "type": "A"},
    {"domain": "ip.fm", "type": "A"},
    {"domain": "www.google.com", "type": "A"},
    {"domain": "www.google.com", "type": "AAAA"}
  ]
}
```

- 如果 `config.json` 中只有一个本地 IPv4 地址，`health` 默认向该地址的 53 端口发送 DNS 查询。可用配置项 `dns` 或命令行参数 `--dns` 指定其他地址。
- `direct_url`、`proxy_url` 和 `dns_probes` 均为可选项。省略时使用 Clatch 的内置默认值，也可按所在地区和路由规则调整。
- 请从流量经过待测网关的主机运行探测。如果直接在网关上运行，可加上 `--conntrack` 核验连接跟踪表中的 HTTPS 流，包括 TUN 的应答方向元组。

<a id="whitelist"></a>

### 直连白名单与中国 IP 段（CN GeoIP）更新

在 Linux systemd 网关、使用路由模式 WAN 的 OpenWrt 路由器和 macOS 主机上，`clatch whitelist` 默认只预览变更。添加 `--apply` 后，Clatch 会以原子方式更新 `policy.json`、当前生效的 eBPF/nftables 或 PF 防护规则，以及正在使用的 TPROXY/TUN 流量接管表。

```sh
clatch whitelist show
clatch whitelist add 198.51.100.10/32 --apply
clatch whitelist import --from-proxy /etc/sing-box/config.json --apply
clatch whitelist import --file /root/direct-cidrs.txt --apply

# 更新 CN GeoIP 时保留自定义条目、代理节点和局域网条目，并校验 SHA-256。
# 拒绝比 /7 更宽的网段，同时检查前缀数量是否过少、与上次相比变动是否过大。
clatch whitelist refresh --geoip /usr/local/share/xray/geoip.dat
clatch whitelist refresh --geoip /usr/local/share/xray/geoip.dat --apply
clatch whitelist refresh --source v2fly --proxy socks5://127.0.0.1:1080 --apply
clatch whitelist refresh --source loyalsoldier --save-geoip /etc/clatch/geoip.dat --apply
```

Linux 网关也支持手动分两步更新策略。先应用新旧策略的交集，再提交新策略。

```sh
clatch policy stage /etc/clatch/config.json /root/policy-tx /root/new-policy.json
clatch policy commit /etc/clatch/config.json /root/policy-tx
```

<a id="cli"></a>

## 面向用户和自动化工具的命令行接口

- **输出格式**。默认以对齐的文本显示结果。所有命令都支持 `--json`、`--format json` 或环境变量 `CLATCH_FORMAT=json`，以便程序读取严格的 JSON 输出。操作失败时，错误信息也采用结构化 JSON 格式。
- **查询命令与配置规范**
  - `clatch version --json` 显示构建版本、目标平台和 BPF 是否已嵌入。
  - `clatch help --json` 导出完整命令目录，包括参数、默认值、退出码，以及各命令是否更改系统状态、是否需要 root 权限和适用平台。`clatch help COMMAND --json` 可查询单个命令。
  - `clatch schema --list` 列出配置模式，`clatch schema <NAME>` 输出对应的 JSON Schema（Draft 2020-12）。支持 `install-profile`、`config`、`policy-source`、`health`、`openwrt`（别名 `routed`）和 `macos`。
  - `clatch completion bash|zsh|fish` 为相应的 shell 生成动态补全脚本。
- **跨平台支持（Linux 和 macOS）**
  - 两个平台都支持 `config check`、`nft render`、`pf render/launchd`、`whitelist show` 和白名单变更预览，以及 `init`、`schema`、`completion`、`upgrade`、`doctor`、`version` 和 `help`。`explain` 可在任意主机上离线运行，添加 `--live` 可查询 Linux TCX 或 macOS PF 的当前状态。
  - GitHub Releases 提供静态编译的 Linux 二进制文件（`amd64`、`arm64`、`armv7`、`riscv64`）、macOS 二进制文件（`arm64`、`amd64`）和 `SHA256SUMS` 校验文件，两个平台均可通过 `clatch upgrade` 在线升级。
  - 在 macOS 上，用 `clatch init macos` 生成 `macos` 配置后，即可原生运行 PF 主机防护命令。若当前平台不支持某个命令，该命令以退出码 `1` 结束，并提示 `UNSUPPORTED_PLATFORM`。
- **退出码**。`0` 表示成功。默认情况下，即使检测到状态降级，`status` 也会返回 `0`。添加 `--strict` 后，任何非健康状态都会使检查失败。`1` 表示检查或操作失败，或平台不支持该命令。`2` 表示参数无效或命令未知。

运行 `clatch help --json` 和 `clatch schema --list --json` 即可获取机器可读的命令定义和配置规范。

<a id="openwrt"></a>

## 在 OpenWrt 路由器上安装

在 OpenWrt 上使用路由模式的 WAN 配置时，内核须支持固定（pin）TCX 出站程序，并安装 `netifd`、`firewall4`、`ip-full` 和 `tc-tiny`。此模式仅支持 IPv4。请将代理作为独立服务运行，并在直连策略中放行每个代理服务器的地址。

1. 按路由器架构选择静态二进制文件：`x86/64` 使用 `clatch-linux-amd64`，`aarch64` 使用 `clatch-linux-arm64`，32 位 ARMv7 使用 `clatch-linux-armv7`，`riscv64` 使用 `clatch-linux-riscv64`。将其安装到 `/usr/sbin/clatch`，然后生成并检查配置文件。
   ```sh
   clatch init routed --lan-device br-lan --lan 192.168.56.0/24 --uplink wan:eth1 --output /etc/clatch/config.json
   clatch init policy --networks 198.18.0.1/32,198.18.0.3/32 --output /etc/clatch/policy.json
   clatch config check
   ```
   配置示例见 [deploy/openwrt/openwrt.example.json](../deploy/openwrt/openwrt.example.json) 和 [deploy/openwrt/policy.example.json](../deploy/openwrt/policy.example.json)。
   若某个接口仍由现有防火墙管理出站流量，请将它列入 `unmanaged_egress_devices`。例如，试运行备用上行链路的防护时，可将主上行接口列入其中。
2. 安装内置的 `netifd` 协议处理脚本 `clatch_static.sh` 和自动生成的 `clatch_dhcp.sh`。仓库中也保留了独立的参考脚本 `deploy/openwrt/clatch_static.sh` 和 `deploy/openwrt/generate-dhcp.sh`。
   ```sh
   clatch install plan
   clatch install apply
   ```
3. 在本地控制台为每个对外 IPv4 接口设置 `proto=clatch_static` 或 `proto=clatch_dhcp`，并填写与该接口对应的 UCI `device`。启用受保护的上行链路前，先禁用独立的 WAN IPv6 接口和流量卸载（flow offloading）。
4. 使用与 Linux 网关相同的顶层命令查看状态、验证防护并管理直连白名单。各平台的配置文件路径均为 `/etc/clatch/config.json`。
   ```sh
   clatch status
   clatch guard verify
   clatch whitelist show
   clatch whitelist add 203.0.113.10 --apply
   clatch whitelist remove 203.0.113.10 --apply
   clatch reload
   clatch explain 198.18.0.1 --live
   clatch stats
   clatch health
   ```
5. 如需接管局域网的 TCP 和 UDP 流量，请安装 `kmod-nft-tproxy`，并将透明代理监听地址设为 `127.0.0.1`。
   ```sh
   clatch tproxy start /etc/clatch/config.json 12345
   clatch tproxy stop
   ```

<a id="macos"></a>

## macOS 主机防护（PF）

在 macOS 上，Clatch 通过独立的 PF 锚点 `com.clatch.guard` 实施出站防护，保留原有的 `/etc/pf.conf`。规则放行回环流量、已配置的局域网和 DHCP 流量、允许直连的 CIDR 网段（`<clatch_direct4>`）以及通过活动代理 `utun` 接口的流量。其余 IPv4 和 IPv6 出站流量一律丢弃。

```sh
# 1. 生成 policy.json 和 macOS 配置，可选择从 Mihomo 导入节点或从 geoip.dat 导入网段
sudo clatch init policy --from-mihomo ~/path/to/clash-verge.yaml --resolve --dns 223.5.5.5 --output /etc/clatch/policy.json
sudo clatch init macos --policy /etc/clatch/policy.json --output /etc/clatch/config.json

# 2. 预览 PF 规则，检查语法和安装计划
clatch doctor
clatch install plan

# 3. 应用配置并启用自动回滚，验证通过后再确认
sudo clatch install apply --trial 600
sudo clatch guard verify
clatch health
sudo clatch install confirm

# 4. 随代理 utun 接口的变化更新 PF 锚点，也可以生成 LaunchDaemon 的 plist 文件
sudo clatch watch --sync-mihomo --dns 223.5.5.5
sudo clatch pf launchd --sync-mihomo --output /Library/LaunchDaemons/com.clatch.guard.plist
```

配置示例见 [deploy/macos/macos.example.json](../deploy/macos/macos.example.json) 和 [deploy/macos/policy.example.json](../deploy/macos/policy.example.json)。

如果主机或代理需要直连上游 DNS 服务器，请在 macOS 配置的 `dns_upstreams` 中添加相应条目。每条规则放行一个 IPv4 地址、协议和目标端口的组合。局域网 DNS 阻断规则优先于此列表。列表默认为空。例如，DNS-over-TLS 服务器可写为 `{"address":"1.1.1.1","protocol":"tcp","port":853}`。修改后运行 `sudo clatch reload`。

TUN 放行规则将新建的 PF 连接状态绑定到创建它的接口。如果从使用浮动 TUN 状态的运行中版本升级，请先重载 Clatch，再清除旧的浮动状态。在 macOS 上，`sudo pfctl -i all -F states` 会清除浮动状态表项，可能会中断现有连接。

<a id="macos-menu"></a>

### 使用菜单栏客户端

在 macOS 13 或更高版本上，安装 Swift 6 命令行工具后，运行 `make macos-menu` 即可构建可选的菜单栏客户端 `dist/ClatchMenu.app`。打开应用，点击菜单栏中的盾牌图标，即可刷新 PF 状态，查看检测到的 TUN 接口和直连网段数，也可以暂停或提前恢复防护。暂停时长以分钟计，默认为 15 分钟，客户端会记住上次输入的有效值。

执行这些操作时，客户端会请求 macOS 管理员授权，并调用现有的 `/usr/local/bin/clatch`。此文件及其各级父目录都必须归 root 所有，均不得是符号链接，不得允许组用户或其他用户写入，也不得带有扩展 ACL。菜单面板的「语言」选项支持「跟随系统」、英语和简体中文，客户端会记住选择。

选择 **管理白名单…** 可以搜索直连网段，也可以添加单个 IPv4 地址或使用网络地址表示的 CIDR 网段。要移除条目，先选中对应条目。确认框会列出要移除的条目，并提醒你移除代理节点的放行条目可能导致代理连接中断。白名单变更沿用 CLI 的策略锁、实时重载和回滚机制。

点击「刷新」可获取最新状态。退出菜单栏客户端后，防护会继续运行。

![Clatch 菜单栏客户端显示的防护状态示例](../macos/ClatchMenu/preview.png)

<a id="windows"></a>

## 保护 Windows 主机

如果应用通过本机的 HTTP 或 SOCKS 代理联网，可以用 Windows 筛选平台（WFP）检查这台电脑所有接口的出站 IP 流量。Clatch 放行 IPv4 回环网段 `127.0.0.0/8`、IPv6 回环地址 `::1` 和你列出的 IPv4 地址，其余目的地址一律阻断。系统原有的防火墙规则仍然生效。TUN 或 VPN 接口也会受到这些规则约束。

<a id="windows-desktop"></a>

### Windows 图形客户端

![Windows 客户端左侧编辑直连白名单，右侧显示对应的规则预览](./assets/windows-desktop-zh.png)

Intel 或 AMD 电脑双击 `clatch-desktop-windows-amd64.exe`，ARM64 电脑双击 `clatch-desktop-windows-arm64.exe`。客户端可独立运行，随 Windows 显示语言使用中文或英文。如果你下载的发行版还没有图形客户端，安装 Go 1.26 或更高版本后，在仓库根目录运行以下 PowerShell 命令。

```powershell
go build -ldflags="-H=windowsgui" -o ClatchDesktop.exe ./cmd/clatch-desktop
.\ClatchDesktop.exe
```

1. 启用防护前，先确认浏览器能通过本机 HTTP 或 SOCKS 代理打开网页。如果你只使用 TUN 模式，Clatch 可能在代理接管流量之前，就拦住发往网站 IP 或 Fake-IP 的数据包。
2. 在白名单中填写**远端代理服务器的 IPv4 地址**，每行一个地址或 CIDR 网段。本机回环地址已自动放行。需要直连局域网服务时，也要填入相应地址。客户端优先读取 `%LOCALAPPDATA%\Clatch\windows.json`。首次启动时，如果想沿用命令行配置，把已有的 `windows.json` 放在图形程序旁边即可。
3. 在这台电脑上点**预览规则**，核对放行地址后点**启用保护**。如果 Windows 提示需要管理员权限，允许后在新窗口中再次点**启用保护**并确认。点**刷新状态**可以核对已安装的规则，再通过代理打开一个网页，确认连接正常。

右键托盘图标可选择**管理白名单**或**暂停防护**。暂停时长默认 15 分钟，可以填写其他正整数；到期恢复，也可点**立即恢复**。窗口收起时计时继续。退出客户端会提前结束暂停，Windows 会回收临时会话，原有 Clatch 规则继续生效。

在 **Language / 语言** 中可以选择跟随系统、简体中文或 English。客户端记住当前 Windows 用户的语言和暂停时长。地址栏支持查找、添加 IPv4 地址或 CIDR、确认删除精确条目；编辑后点**启用保护**应用草稿。

点窗口的关闭或最小化按钮后，Clatch 会收起到任务栏右下角。单击时钟旁的 Clatch 图标即可重新打开窗口。如果图标被折叠，先点向上箭头（`^`）。要退出客户端，右键单击 Clatch 图标，选择**退出客户端**。

**如果启用后断网**，打开窗口并点**解除保护**。退出客户端或重启电脑后，已安装的规则仍然生效。你也可以用下文的命令在管理员 PowerShell 中移除规则。

<a id="windows-cli"></a>

### Windows 命令行

在包含 Windows 程序的发行版中，x64 电脑选择 `clatch-windows-amd64.exe`，ARM64 电脑选择 `clatch-windows-arm64.exe`。用 `Get-FileHash -Algorithm SHA256` 计算下载文件的校验值，与 `SHA256SUMS` 中的对应条目比对，再把程序重命名为 `clatch.exe`。发行前可在本仓库用 Go 1.26 或更高版本运行 `go build -o clatch.exe ./cmd/clatch`。

把[示例配置](../deploy/windows/windows.example.json)复制为 `windows.json`，将示例 IP 换成实际代理服务器的 IPv4 地址，并保留表示单个地址的 `/32`。DNS、DHCP 和局域网服务如果需要直连，也要添加相应地址。运行 `clatch.exe schema windows` 可以查看配置格式。

> [!WARNING]
> 请在本机控制台应用规则。白名单如果漏了远程管理地址，远程连接可能立即中断。Windows 版没有试用回滚计时器，请保留管理员终端和可执行文件，以便移除规则。

```powershell
.\clatch.exe windows plan --config .\windows.json
# 检查预览后，在管理员 PowerShell 中运行
.\clatch.exe windows apply --config .\windows.json --yes
.\clatch.exe windows verify --config .\windows.json
```

`verify` 会核对已安装的 WFP 规则和配置，实际连通性还需分别测试代理和直连地址。退出命令行后规则仍然生效，重启后由基本筛选引擎（BFE）加载。修改配置后再次运行 `apply`，即可在一个事务中替换规则。要恢复原有的出站规则，在管理员终端运行 `.\clatch.exe windows remove --yes`，即使配置文件丢失也能移除。

<a id="build"></a>

## 从源码构建

使用 Go 1.26 或更高版本，可构建 Linux 静态发行版二进制文件（`CGO_ENABLED=0`，内嵌 eBPF 对象）和 macOS 原生二进制文件（`make` 或 `make build`）。
在本机重新编译 eBPF 对象需要支持 BPF 目标的 Clang、Linux UAPI 头文件和 `libbpf` 头文件。在 macOS 或缺少这套工具链的主机上，`make` 默认使用项目提供的 Debian 容器构建 eBPF 对象（`BPF_MODE=auto`）。也可以显式指定 `BPF_MODE=container` 或 `BPF_MODE=native`。

```sh
make                      # 构建适用于当前主机的原生二进制文件（dist/clatch-<os>-<arch>）
make -j4 linux            # 构建内嵌 eBPF 的 Linux 和 OpenWrt 二进制文件（amd64、arm64、armv7、riscv64）
make darwin               # 构建两种架构的 macOS 发行版二进制文件（arm64、amd64）
make windows              # 构建 Windows 命令行和图形客户端（amd64、arm64）
make -j4 release          # 构建 Linux、OpenWrt、macOS 和 Windows 程序，并生成 dist/SHA256SUMS
make verify               # 在本地运行与 CI 一致的完整验证流程
make help                 # 列出所有构建目标和可配置变量
```

如需在不同主机上复现发行版构建，可指定始终在项目提供的 Debian 容器中编译 eBPF 对象。

```sh
make -j4 release BPF_MODE=container VERSION=v0.2.0
```

构建产物包括 `dist/clatch-linux-amd64`、`dist/clatch-linux-arm64`、`dist/clatch-linux-armv7`、`dist/clatch-linux-riscv64`、`dist/clatch-darwin-arm64`、`dist/clatch-darwin-amd64`、`dist/clatch-windows-amd64.exe`、`dist/clatch-windows-arm64.exe`、`dist/clatch-desktop-windows-amd64.exe`、`dist/clatch-desktop-windows-arm64.exe` 和 `dist/SHA256SUMS`。

<a id="verification"></a>

## 验证与底层工具

- 运行 `make verify` 执行完整的离线验证，包括跨平台 `go vet` 检查、数据竞争检测、交叉编译、Shell 脚本检查和 CLI JSON 输出的冒烟测试。
- `bpf`、`nft render`、`pf`、`tproxy` 和 `managed-tun` 等底层子命令可用于高级诊断和自定义网络配置。使用 `clatch bpf` 时，对象路径传入 `-` 即可选择内嵌的 eBPF 对象。
