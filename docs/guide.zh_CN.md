# Clatch 安装与运维指南

[项目首页](../README.zh_CN.md) · [English guide](guide.md)

**安装**　[运行要求](#requirements) · [Linux 网关](#linux) · [OpenWrt 路由器](#openwrt) · [macOS 主机](#macos) · [Windows 主机](#windows)

**桌面**　[通用操作](#desktop) · [Linux 网关](#linux-desktop) · [Mac 客户端](#macos-menu) · [Windows 客户端](#windows-desktop) · [升级与回退](#desktop-rollback) · [桌面端开发](../apps/desktop/README.md#zh-cn)

**运维**　[状态与诊断](#operations) · [健康探测](#health) · [直连白名单](#whitelist) · [升级与卸载](#upgrade)

**参考**　[命令行接口](#cli) · [从源码构建](#build) · [验证](#verification)

Clatch 为 Linux 代理网关（systemd 和 OpenWrt）、macOS 和 Windows 主机提供出口防护，默认阻断未经允许的直连流量。
在 Linux 上，`nftables` 和固定在内核中的 TCX eBPF 出站程序分别检查直连目的地址。即使进程退出或 `nftables` 重载，内核仍会执行防护策略。
在 macOS 上，Clatch 使用专用 PF 锚点 `work.ontology.clatch.guard` 保护 IPv4 出站流量，自动跟踪代理的 `utun` 接口，并支持定时回滚。
在 Windows 上，Clatch 通过 Windows 筛选平台（WFP）的持久规则限制所有网卡的直连流量。

```text
局域网客户端 ─▶ 代理（TPROXY / TUN）─▶ nftables 防护 ─▶ TCX eBPF 出站检查 ─▶ WAN
                                      │                │
                                      │                └─ 内核独立进行最长前缀匹配（LPM），默认阻断
                                      └─ 丢弃未经允许的直连流量
```

Clatch 使用 Go 管理配置、内核状态和运维操作，使用 C 编写 eBPF 数据包分类器。macOS、Windows 和 Linux 单臂网关的桌面客户端共用 MyGo 界面。项目源码采用 GPL-2.0-only 许可证，依赖项沿用各自的上游许可证。

<a id="requirements"></a>

## 运行要求

- **Linux 内核**需要 6.6 或更高版本，支持固定 TCX eBPF 程序，并提供 `bpffs` 文件系统。
- **Linux 主机工具**包括 `nft`、`ip`、`tc` 和 `sysctl`。使用可选的 `clatch health --conntrack` 检查时，还需安装 `conntrack`。
- **Linux systemd 网关**（如 Debian 13+、Ubuntu 24.04+/26.04+）需要通过 `ifupdown`（`/etc/network/interfaces`）或 `systemd-networkd` / Netplan 配置静态 IPv4，并安装 `systemd`、`ping` 和 `traceroute`。代理后端可选 `xray-core`、`v2ray-core`、`mihomo`（TPROXY/TUN）、`sing-box`（TPROXY/TUN），或遵循 `SO_MARK=128` 约定的 `generic` 后端（TPROXY/TUN）。托管 TUN 后端使用 `clatch-tun` 接口。
- **OpenWrt 路由器**需要 25.12 或更高版本，以及 `netifd`、`firewall4`、`ip-full` 和 `tc-tiny`。如需接管局域网流量，还可安装 `kmod-nft-tproxy`。
- **macOS 主机防护与离线验证**可使用原生二进制文件 `clatch-darwin-arm64` 或 `clatch-darwin-amd64`，也可运行 `make` 在本机构建。PF 主机防护支持 `init macos`、`install`、`status`、`guard verify`、`explain --live`、`reload`、`watch`、`pf render/launchd/log`、`stats`、`health`、`whitelist`、`upgrade` 和 `uninstall`。也可使用 `config check`、`nft render`、`explain`、`schema` 和 `doctor` 离线检查 Linux 和 OpenWrt 配置或生成规则。仅适用于 Linux 的 TCX/nftables 命令会提示所需平台。
- **Windows x64 或 ARM64 主机**需要本机 HTTP 或 SOCKS 代理。编辑白名单无需提权，应用更改需要管理员权限。
- **公网出口仅支持 IPv4**，Clatch 会阻断公网 IPv6 出站流量。

在 Linux、OpenWrt 或 macOS 上运行 `clatch doctor` 检查运行要求。Windows 请参阅[预览和核验规则](#windows-cli)。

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

在 Linux、OpenWrt 和 macOS 上，以下运维命令默认读取 `/etc/clatch/config.json`，可用 `--config` 指定其他配置文件。默认输出便于阅读的文本。要获取结构化 JSON，可添加 `--json` 或设置环境变量 `CLATCH_FORMAT=json`。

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

### 查询一条出站连接

```sh
clatch explain 192.168.1.1 --proto udp --port 53 --source-port 54321 --interface en0 --json
clatch explain 192.168.1.1 --proto tcp --port 443 --interface en0 --live
clatch windows explain 192.0.2.1 --config windows.json --proto tcp --port 443
```

只传 IP 可查地址范围。TCP 或 UDP 查询须提供目标端口，源端口和出口接口可选。Mac 上的回环接口和已信任的隧道优先于直连名单。启用局域网 DNS 保护时，局域网的 TCP 和 UDP 53、853 端口会在局域网放行、指定 DNS 上游和直连名单之前被阻断。只知道地址时，端口例外可能需要补充信息。

`verdict` 来自配置，`config_origins` 在能识别时列出静态名单、GeoIP、节点同步或 Windows 回环授权。加 `--live` 后可看 `live_verdict` 和 `live_matches_config`。Mac 读取 PF 直连表，查询 utun 时还对照已加载的隧道，其他条件按配置推算。Linux 读取 TCX 策略。Windows 命令离线评估受保护网卡的配置，端口不会改变其判定。查询不会连接该 IP，也无法证明整套内核规则、路由或已有连接的状态。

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

删除条目或在 Mac 上停止域名同步前，可运行 `clatch whitelist remove 192.0.2.1/32 --json` 或 `clatch whitelist unfollow node.example.org --json`，用实际条目替换示例。省略 `--apply` 只预览。`impact.revoked_ipv4` 统计将失去直连名单授权的 IPv4 地址数，`retained_ipv4` 统计仍由其他来源覆盖的地址，`entries[].covered_by` 列出覆盖来源。每个地址只计一次。桌面端使用当前名单快照或 Windows 草稿，无法估算时会提示。实际应用前名单仍可能变化，预览不检查系统规则、路由或活动连接。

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

为避免覆盖其他人刚刷新的分组，可从 `clatch whitelist show --json` 读取 `sources.geoip_state_sha256`，在 `clatch whitelist refresh` 的数据源参数后追加 `--expect-geoip-state HASH`，将 `HASH` 替换为该值。CLI 会在持有策略写锁时核对快照，确认一致后才应用更新。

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
  - `clatch schema --list` 列出配置模式，`clatch schema <NAME>` 输出对应的 JSON Schema（Draft 2020-12）。支持 `install-profile`、`config`、`policy-source`、`health`、`openwrt`（别名 `routed`）、`macos` 和 `windows`。
  - `clatch completion bash|zsh|fish` 为相应的 shell 生成动态补全脚本。
- **跨平台支持（Linux 和 macOS）**
  - 两个平台都支持 `config check`、`nft render`、`pf render/launchd`、`whitelist show` 和白名单变更预览，以及 `init`、`schema`、`completion`、`upgrade`、`doctor`、`version` 和 `help`。`explain` 可在任意主机上离线运行，添加 `--live` 可查询 Linux TCX 或 macOS PF 的当前状态。
  - GitHub Releases 提供静态编译的 Linux 二进制文件（`amd64`、`arm64`、`armv7`、`riscv64`）、macOS 二进制文件（`arm64`、`amd64`）和 `SHA256SUMS` 校验文件，两个平台均可通过 `clatch upgrade` 在线升级。
  - 在 macOS 上，用 `clatch init macos` 生成 `macos` 配置后，即可原生运行 PF 主机防护命令。若当前平台不支持某个命令，该命令以退出码 `1` 结束，并提示 `UNSUPPORTED_PLATFORM`。
- **退出码**。`0` 表示成功。默认情况下，即使检测到状态降级，`status` 也会返回 `0`。添加 `--strict` 后，任何非健康状态都会使检查失败。`1` 表示检查或操作失败，或平台不支持该命令。`2` 表示参数无效或命令未知。

管理 Windows 主机防护请使用 [`clatch windows`](#windows-cli)。运行 `clatch help --json` 和 `clatch schema --list --json` 即可获取机器可读的命令定义和配置规范。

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
4. 使用与 Linux 网关相同的顶层命令查看状态、验证防护并管理直连白名单。两者的默认配置文件路径均为 `/etc/clatch/config.json`。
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

   USB 重新接入时，设备名可能不变，接口索引却会变化。Clatch 在上联防护验证成功后（包括 DHCP 续租）及 netifd 拆除上联时，持有路由模式的操作锁检查配置内的 WAN 对象。仅回收已脱离接口、程序与关联 map 均通过校验的 TCX 出口对象。共享、身份不明和当前上联的对象会保留。回收失败不会放宽防护或阻断 DHCP。升级后运行 `clatch install apply` 更新协议脚本，启用拆除上联时的清理。

   使用 `clatch status --json` 查看 `details.wan_pins`，或运行 `clatch doctor`。用 `clatch guard gc --dry-run --json` 查看每套对象的处理结果（默认只预览），用 `clatch guard gc --apply` 重新扫描并回收。中断后，下次清理会重新核实 `clatch-gc-*` 中的对象。遇到跳过项，请先核对路径和原因。

5. 如需接管局域网的 TCP 和 UDP 流量，请安装 `kmod-nft-tproxy`，并将透明代理监听地址设为 `127.0.0.1`。
   ```sh
   clatch tproxy start /etc/clatch/config.json 12345
   clatch tproxy stop
   ```

<a id="desktop"></a>

## 使用桌面端

**防护**页在一屏内呈现防护状态、连接检查、地址查询和系统规则。**核验规则** 读取系统状态。**检查连接** 单独发起 DNS 和 HTTPS 请求，默认目标为 `www.baidu.com` 和 `ip.fm`，部分平台支持配置其他目标。策略可能按预期阻断直连测试，代理访问也可能因缺少出口证据而显示“未检查”。请结合常用应用的实际表现判断。

在 **防护 → 这个地址能直连吗？** 输入 IPv4 或 IPv6。选 TCP 或 UDP 后填写目标端口，即可查询一条连接。Mac 和 Linux 对照当前规则及配置，Windows 使用含未应用改动的草稿。点 **前往直连名单** 只会填入地址。放行范围覆盖所有应用和端口，Linux 上也会影响网关后的设备。

Mac 的**系统规则**会列出 PF 已放行的所有代理隧道。如果检测到的隧道与系统规则不一致，以已加载的规则为准。显示“无”表示已核实没有放行的隧道，“—”表示无法确认。

Mac 和 Windows 的**拦截日志**可以切到**聚合视图**。搜索先筛选原始事件，再按进程与 PID、源 IP、目标 IP 和端口、协议、接口、规则和筛选器标识分组。源端口不同的重试可合并。**明细**显示组内事件，**查询规则**使用最新匹配事件，缺少端口时只查 IP。历史拦截和现行规则分开展示，Windows 查询使用草稿。计数仅限当前窗口保留的最近 500 条记录。

Mac 还可以输入完整域名。点击 **查询** 或按回车后，Clatch 通过系统 DNS 获取公网 IPv4，逐个显示直连规则的判定。若解析结果包含非公网地址、Fake-IP 或超过 8 个地址，Clatch 不会据此判断。查询不会保存域名或修改规则，也无法证明网站可用。

域名查询结果中可能提供 **放行 IP…** 或重新加载规则，变更需另行确认。若需持续放行你控制的代理域名，请先在 **设置 → 防护策略** 启用后台守护，再查询该域名并确认 **同步域名…**。后台守护会信任系统 DNS 后续返回的公网 IPv4。所有已同步的节点域名都可在 **直连名单** 或域名查询结果中查看并 **停止同步…**。

在 macOS 和 Windows 上，**直连名单 → 从本机代理导入…** 会从 Clash Verge、Mihomo Party（Clash Party）和 FlClash 只读提取服务器地址与节点名称，不保存订阅链接或凭据。检测到多个可用配置时可选择来源。在代理客户端切换配置后，点击**重新读取**。支持按节点名、域名或 IP 筛选。已有防护的 Mac 在直连名单中点击**查询**时才会解析该域名。Windows 上公网 IPv4 服务器可直接加入草稿。

在 **防护 → 系统规则** 查看和核验防护。在 macOS 上，Clatch 防护本机所有网络接口，仅放行已识别的代理隧道和白名单地址。Mac 和 Windows 只在打开日志窗口时收集拦截记录，关闭即清空。Linux 显示当前网关可提供的累计拦截数据包数量。

在 **防护** 页（或托盘 / 菜单栏）点击 **暂停防护** 时，可在确认弹窗内直接选择暂停时长（5 / 15 / 30 / 60 分钟或自定义分钟数）。点右上角齿轮进入 **设置**，管理语言、外观、登录启动、异常通知、Mac 后台守护与应用更新。登录启动只打开客户端，Mac 的后台守护另行管理。

默认显示两个图标。在**设置**中可分别隐藏 Dock 图标或关闭菜单栏图标，改动立即生效并在下次启动时保留。在 macOS 上，开启菜单栏图标后关闭全部窗口时，也会自动隐藏 Dock 图标，直到重新打开窗口。Windows 对应任务栏和系统托盘。Ubuntu 仅在 X11 下支持隐藏 Dock 图标，Wayland 下该选项不生效。顶栏图标需要桌面环境支持 AppIndicator 或其他系统托盘实现。

从菜单栏或托盘可检查连接、暂停或恢复防护、打开名单和设置。托盘图标关闭或不可用时，登录启动会显示主窗口，关闭主窗口会退出客户端。Linux 需要先使用一次托盘菜单，关闭窗口后才会留在托盘。若两个图标都已隐藏，可再次启动 Clatch 恢复最小化的窗口。

| 操作 | macOS | Windows / Linux |
| --- | --- | --- |
| 防护、直连名单 | ⌘1、⌘2 | Ctrl+1、Ctrl+2 |
| 设置 | ⌘, | Ctrl+, |
| 搜索直连名单，或在防护页聚焦地址查询框 | ⌘F | Ctrl+F |
| 核验规则 | ⌘R | Ctrl+R |
| 取消确认、关闭弹窗或返回防护页 | Esc | Esc |

[设置](./assets/desktop/settings-zh.png) · [暂停](./assets/desktop/paused-zh.png) · [启用向导](./assets/desktop/setup-zh.png)均使用示例数据，原生窗口按钮由系统绘制。

<a id="linux-desktop"></a>

### Linux 网关桌面端

适用于本机运行的 systemd 单臂网关。需要 GTK 4.14 或更高版本、Vulkan 驱动或软件渲染器、`pkexec` 和桌面 polkit 授权代理。根据架构选择 `clatch-desktop-linux-amd64.tar.gz` 或 `clatch-desktop-linux-arm64.tar.gz`，先根据同版 `SHA256SUMS` 核验文件，或在仓库运行 `make linux-desktop`。以下示例使用 amd64 包。

```sh
tar -xzf clatch-desktop-linux-amd64.tar.gz
cd clatch-desktop-linux-amd64
./install.sh --check
sudo ./install.sh
clatch-desktop
```

用普通账户启动桌面端。安装脚本只安装客户端、应用入口、图标、受限辅助程序和首次安装专用 CLI，保留现有网关和配置。已有网关请点 **授权核验**，进入名单后点 **刷新**。读取规则、查询地址、检查连接和变更均需按系统提示授权。名单变更确认后直接应用。

首次安装前，请管理员按[网关准备步骤](#linux)生成并检查 `/root/gateway-profile.json`、直连策略和代理配置。文件和上级目录须由 root 持有，禁止组用户和其他用户写入。请保留 `/usr/local/sbin/clatch` 和 `/root/clatch-install` 路径空闲。仅在本机控制台打开 **启用向导**，预览网络、接口和代理设置后再确认试用。试用 10 分钟，未确认时系统会尝试自动回滚。先检查连接，再实测网关后的设备。核验通过且有探测结果后，点 **保留防护…** 并确认，或点 **立即回滚…**。回滚会保留备份，也可能保留应急防护。重试前请管理员核对恢复结果和备份目录。外部工具发起的其他试用请用原安装工具处理。

[查看 Linux 网关界面](./assets/desktop/linux-zh.png)

<a id="macos"></a>

## macOS 主机防护（PF）

在 macOS 上，Clatch 通过独立的 PF 锚点 `work.ontology.clatch.guard` 实施出站防护，保留原有的 `/etc/pf.conf`。规则放行回环流量、已配置的局域网和 DHCP 流量、允许直连的 CIDR 网段（`<clatch_direct4>`）以及通过活动代理 `utun` 接口的流量。其余 IPv4 和 IPv6 出站流量一律丢弃。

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

# 4. 可选。注册后台守护并核对加载状态
sudo /usr/local/bin/clatch install enable-watch
sudo /usr/local/bin/clatch status
```

新注册的后台守护使用固定服务名 `work.ontology.clatch.watch`，由 launchd 运行 `clatch watch`，读取 `/etc/clatch/config.json`。自定义 PF 锚点不影响新服务名。仅在防护正常且试用安装已确认后启用。它会立即启动，开机后由系统自动加载。默认每 3 秒检查 PF 和代理接口，启动时、网络或策略变化时以及每 20 轮定时检查时完整核对直连表。它遵守暂停设置，不自动导入 Mihomo 节点。开机时服务可能先显示已加载，随后才完成首次修复，实际防护以 `sudo clatch guard verify` 为准。运行 `sudo /usr/local/bin/clatch install disable-watch` 停用守护并取消开机启动，当前 PF 规则保持不变。手动回滚安装或试用到期回滚时，Clatch 会先移除自己注册的守护任务，防止自动修复重新加载规则。

如需自行管理，可用 `sudo clatch watch --sync-mihomo --dns 223.5.5.5` 在前台运行，或用 `clatch pf launchd --sync-mihomo` 生成自定义 plist。生成命令只输出配置。请避免同时运行多个守护进程。自定义任务由原安装者管理，菜单不会接管或覆盖它。

配置示例见 [deploy/macos/macos.example.json](../deploy/macos/macos.example.json) 和 [deploy/macos/policy.example.json](../deploy/macos/policy.example.json)。

如果主机或代理需要直连上游 DNS 服务器，请在 macOS 配置的 `dns_upstreams` 中添加相应条目。每条规则放行一个 IPv4 地址、协议和目标端口的组合。局域网 DNS 阻断规则优先于此列表。列表默认为空。例如，DNS-over-TLS 服务器可写为 `{"address":"1.1.1.1","protocol":"tcp","port":853}`。修改后运行 `sudo clatch reload`。

TUN 放行规则将新建的 PF 连接状态绑定到创建它的接口。如果从使用浮动 TUN 状态的运行中版本升级，请先重载 Clatch，再清除旧的浮动状态。在 macOS 上，`sudo pfctl -i all -F states` 会清除浮动状态表项，可能会中断现有连接。

<a id="macos-identity"></a>

### 升级已有 Mac 安装

`clatch init macos` 会在新配置中明确写入 `work.ontology.clatch.guard`。对于 schema 1 的旧配置，省略 `anchor` 或留空仍会使用 `com.clatch.guard`。只升级程序时，现有锚点和已注册的守护任务保留原名。

#### 在 App 内升级组件

换用已核验的新版 `Clatch.app` 后打开应用。启动时，App 会在本机核对 CLI 和 **Clatch Sentinel（哨兵）** 的版本，无需授权。**防护概览**会列出有更新的组件、当前版本和随包版本。点**升级组件…**，在 macOS 授权一次。取消后可重试。也可以随时在**设置 → 本机组件**查看版本和重新核验。

两个组件分别比较版本。只升级较旧的组件，缺失的会一并安装。早期版本的 Clatch Sentinel 如果没有版本号，界面会显示“旧版”。同版本和更高版本会保留。组件检查只读取本机版本。要更新 App 本身，请用[设置 → 检查更新](#desktop-rollback)。试用或暂停期间请先完成试用或恢复防护。如 CLI 升级被防护核验阻止，请先在概览和诊断中处理防护异常。

安装器先确认新版 Clatch Sentinel 能响应当前账户的查询，再用随包 CLI 执行本地升级。已有配置时会在替换 CLI 前后核验防护。CLI 升级失败时，安装器会尝试恢复旧版 Clatch Sentinel。升级完成后 App 自动重读版本和防护状态。升级不会迁移 PF 锚点或改名后台守护，迁移方式见下方手动升级步骤。

#### 从本机源码升级

如果已安装 `/usr/local/bin/clatch` 并使用 `/etc/clatch/config.json`，请先备份配置和策略，保留本机控制台。用原登录账户在可信的仓库根目录运行，**不要给 make 加 sudo**。构建需要 Go 1.27.3 或更高版本和 Apple 命令行工具。

```sh
make macos-upgrade-plan   # 构建到 dist/macos-local，核对签名和版本，不提权、不安装
# 退出 Clatch（旧版名为 ClatchMenu），并结束自己在前台运行的 clatch watch
make macos-upgrade        # 依次完成终端和系统授权，成功后打开新菜单
sudo /usr/local/bin/clatch guard verify
```

只构建时用 `make macos-local-build`。这三个目标都使用当前工作区源码，包含未提交的修改。CLI 版本默认取自 `git describe --tags --always --dirty`，可用 `VERSION` 覆盖。构建不会提交 Apple 公证。

升级会重新构建，调用 `clatch upgrade --from` 备份并核验 CLI，再用应用内的安装脚本更新 Clatch Sentinel，最后安装到 `~/Applications/Clatch.app`。如果该目录中只有旧版 `ClatchMenu.app`，升级会用 `Clatch.app` 替换它。如果两个名称都存在，只更新 `Clatch.app`。其他位置的应用副本会保留。若取消 Clatch Sentinel 授权或安装失败，CLI 已升级，原菜单保留，处理提示后可重试。升级保留现有配置、PF 锚点和运行中的后台守护。需要迁移时见下方第 4 步。

#### 手动升级与可选的标识迁移

1. 备份配置和策略，退出旧菜单应用，更新 `/usr/local/bin/clatch` 并整体替换应用包。保留本机控制台。如有自己在前台运行的 `clatch watch`，请先结束该进程。
2. 在已核验的应用所在目录，用原登录账户运行 `bash Clatch.app/Contents/Resources/install-reader.sh`。授权后，安装脚本会以该账户通过套接字查询 `work.ontology.clatch.reader`，成功后才移除匹配的 `org.3craft.clatch.reader`。账户不符或安装文件被改动时会停止。新版 Clatch Sentinel 的 plist 和套接字均不存在时，菜单应用仍能查询旧版。
3. 打开 Clatch。新偏好域 `work.ontology.clatch.menu` 中缺少的语言和暂停时长会从 `org.3craft.clatch.menu` 逐项继承。已有值和旧偏好域均保留。
4. 按需迁移 PF 锚点和后台守护。此命令仅处理 `/etc/clatch/config.json`。请先确认试用安装、恢复暂停的防护并完成核验。查看预览后再加 `--yes` 执行。

```sh
sudo /usr/local/bin/clatch guard verify
sudo /usr/local/bin/clatch install migrate-identity --json
sudo /usr/local/bin/clatch install migrate-identity --yes
sudo /usr/local/bin/clatch guard verify
sudo /usr/local/bin/clatch status --json
```

迁移只更改旧默认 PF 锚点和 Clatch 托管的守护任务名，保留自定义锚点、PF 启用令牌和守护加载状态。原先没有注册守护的主机仍保持未注册。若目标已被占用、检测到同名外部任务或 PF 文件不匹配，命令会停止，请与原安装者核对。执行失败时，Clatch 会尝试恢复原配置、规则和服务。若提示恢复不完整，请在本机控制台检查 `status` 和 `guard verify` 再重试。`install rollback` 会撤销防护，请勿用它回退标识。

<a id="macos-menu"></a>

### 使用 Mac 桌面客户端

在 macOS 13 或更高版本上打开已核验的 `Clatch.app`。首次使用时，在**防护概览**点**安装 CLI 和 Clatch Sentinel…**，按 macOS 提示授权一次。两个组件都随 App 提供，无需另行下载或打开终端。取消后可随时重试。

安装完成后，App 会通过当前登录账户核验 Clatch Sentinel 并刷新防护状态。安装组件不会启用防护、改写 PF 配置或注册后台守护。准备好后，点**打开启用向导**，预览并试用防护。

如[发行版](https://github.com/3Craft/Clatch/releases)提供对应的桌面 ZIP 包，Apple 芯片机型选择 `clatch-desktop-darwin-arm64`，Intel 机型选择 `clatch-desktop-darwin-amd64`。解压前用 `shasum -a 256` 计算 ZIP 的校验值，并与同版 `SHA256SUMS` 核对。以 `-adhoc.zip` 结尾的包只使用临时签名，缺少 Developer ID 签名和 Apple 公证。也可以按下列步骤从可信源码在本机构建。详见[打包与签名](../apps/desktop/README.md#zh-cn)。

如需从源码构建，请在 Mac 上安装 Go 1.27.3 或更高版本和 Apple 命令行工具，在仓库根目录运行以下命令。

```sh
make macos-menu
open dist/Clatch.app
```

安装器会将 CLI 安装到 `/usr/local/bin/clatch`，要求已有 CLI 签名标识匹配、`version --json` 返回的 `cli_schema_version` 为 1。该文件、`/usr/local` 和 `/usr/local/bin` 均须归 root 所有，不得是符号链接、带有扩展 ACL 或允许组用户和其他用户写入。遇到冲突请与原安装者核对，安装器不会覆盖冲突文件或接管其他账户安装的 Clatch Sentinel。已有安装的更新请参阅[升级已有 Mac 安装](#macos-identity)。

**Clatch Sentinel（哨兵）** 在 macOS 上提供只读查询，由系统按需启动，空闲后退出。该账户下的本地进程均可通过 Unix 套接字读取防护状态、白名单和本机 Clatch 的实时拦截记录，包括其他账户的出站拦截信息。哨兵不监听网络端口，不能修改规则，也不会启动自动修复。哨兵不可用时，查询会提示失败，不会弹窗要求提权。

**回滚后重新试用。** 如果概览显示“未启用”且已有配置，可以先升级组件。保持 TUN 连接，检查常用代理分组分别使用哪个节点。点**打开启用向导**，留空可沿用原名单，也可点**从本机代理导入…**补选缺少的节点。从**直连名单**导入也会进入向导。预览时核对服务器的真实 IPv4。开始试用前会将 `+` 标出的地址存入直连名单，所有应用都可直连。回滚会撤销本次防护，保留名单和新增地址。

**沿用名单或重新配置。** 在“未启用”状态下，打开启用向导。要保留名单并首次添加中国大陆 IPv4 网段，直接打开**下载 GeoIP CN** 即可，无需重新选节点。预览会下载并校验 V2Fly 数据。试用前保存的新增地址和 GeoIP CN 网段在普通回滚后仍保留。所有应用均可直连这些网段。已有 GeoIP 选择时，关闭下载开关可沿用原配置。

选择**重新配置**可从空白名单开始，重新选择节点和可选的 GeoIP CN。点**沿用原名单**放弃草稿。预览和取消不会改动系统。确认并授权试用后，Clatch 在状态目录的 `before-setup-*` 下备份原名单和 GeoIP 状态，以新选择替换全部原条目（包括跟随域名）。隧道设置、CLI 和哨兵保留。确认保留防护后将沿用新名单。手动回滚或到期回滚成功后恢复原名单。如检测到其他修改，Clatch 会保留备份并停止覆盖。试用期间如要重选，请先回滚。如到期后仍显示“试用已到期”，请先核验规则。若自动回滚尚未完成，选择“立即回滚”并授权。

**启动后显示“防护未生效”** 时，说明 PF 仍在运行，但系统主规则集没有挂载已安装的 Clatch 规则。此时应用可能直连。请在本机连接 TUN 代理，点 **重新核验**。如果仍未生效，点 **恢复防护…**。确认并授权后，Clatch 会按已有配置重载 PF 并重新核验，不会重建直连名单。重载可能中断连接或替换其他正在生效的 PF 规则。若还使用其他 PF 工具，请先核对 **诊断 → PF 核验详情**。暂停或试用期间请按原流程恢复或回滚。

1. 启动时自动核验防护。**防护概览** 显示核验时间和直连网段数，**诊断** 显示 PF 状态和代理接口。查询失败可重试。首次启用请连接 TUN 代理，点**打开启用向导**。选择**从本机代理导入…**，若有多个来源则先选择客户端，再按名称筛选并选用需要的节点，点**关闭**返回。也可以手填服务器 IPv4 或域名，多个地址用英文逗号分隔，无需查询出口 IP。预览时只解析所选域名。若系统 DNS 仅返回 198.18.0.0/15 内的 Fake-IP，客户端会尝试向当前用户的本机 Clash Verge 服务查询真实地址。若提示 FlClash Fake-IP，在 FlClash 的**工具 → DNS → DNS 模式**中临时选择 **redir-host**，重新预览。预览列出真实地址后即可恢复原模式，也可直接手填服务器的真实 IPv4。使用 FlClash 的 Mac 默认 TUN 时，Clatch 仅用 28.0.0.0/32 识别隧道，不把 Fake-IP 地址池加入直连名单。确认后仅放行列出的服务器 IPv4，不自动跟随域名变化。已有配置则沿用配置。预览后确认开始 10 分钟试用。先检查连接并实测应用，核验通过后确认保留防护，也可立即回滚。未确认的试用到期会尝试自动回滚。请同时升级 CLI、应用和 Clatch Sentinel，旧版本可能无法预览或查询 IP。
2. 在**设置**的**后台守护**一行点**启用…**，确认并授权后注册。**已加载**表示系统已加载守护任务，实际防护结果看面板顶部。点**停用…**只会取消后台守护。升级时请配套更新 CLI、菜单应用和 Clatch Sentinel。
3. 点**直连名单**，即可查看、刷新和搜索网段，无需管理员授权。可以添加一个 IPv4 地址或对齐的 CIDR 网段，也可以选中要移除的精确条目。**确认并授权后立即生效**，至少保留一个条目。移除代理节点可能导致断连。如果已有网段覆盖目标地址，客户端会提示。改动后重新打开面板即可核验。
4. 如需临时允许直连，在设置中输入正整数分钟数，确认**暂停防护**。默认时长为 15 分钟。退出客户端会保留当前防护和暂停计划。面板保持打开时，到期后会自动核验恢复结果。暂停期间如需编辑白名单，先点**立即恢复**。若恢复失败，运行 `sudo /usr/local/bin/clatch resume`，再用 `sudo /usr/local/bin/clatch status` 核验。

客户端会记住上次有效的暂停时长和语言偏好。直连名单页按地区汇总上次导入的 GeoIP 网段。搜索和移除只针对自定义条目，防护面板仍显示全部网段数。缺少有效快照时，窗口会保留完整列表。可用 `clatch whitelist show --all` 查看全部网段。

如需允许所有应用直连中国大陆 IPv4 网段，在首次启用向导中打开**下载 GeoIP CN**（默认关闭）。点**预览变更**时，客户端会下载 V2Fly 数据并校验 SHA-256，确认前不会改写策略。下载失败可关闭此选项后重试。已启用防护且尚未导入任何地区时，可在**直连名单 → GeoIP CN → 下载…**中补充导入。

只导入了 CN 时，点 **GeoIP CN** 行右侧的**更新…**，核对数据源并确认。客户端沿用能识别的 V2Fly 或 Loyalsoldier 来源，无法识别时默认使用 V2Fly。下载和校验 SHA-256 无需提权。当 Clatch Sentinel 确认完整快照与下载内容一致时，客户端会提示已是最新。否则，应用时可能需要 Touch ID 或管理员授权。更新会保留自定义条目，并执行与命令行相同的网段安全检查。

请配套更新 CLI、菜单应用和 Clatch Sentinel。使用旧版 Clatch Sentinel 时，CN 分组为只读。其他地区和多地区组合始终为只读。下载或授权期间若有其他刷新操作改变了快照，客户端会停止更新。请刷新白名单并核对分组后重试。

如需卸载 Clatch Sentinel，请退出菜单应用，在已核验的应用所在目录，用原登录账户运行 `bash Clatch.app/Contents/Resources/install-reader.sh --uninstall`。脚本会核对归属，移除 Clatch Sentinel 及其套接字，保留 PF 规则、后台守护和策略文件。

#### 切换 Wi-Fi、有线网络和手机热点

启用 **设置 → 防护 → 后台守护** 后，macOS 通知网卡状态、地址或路由变化时，守护进程会合并连续通知，重新核验 PF 规则、直连表和可信隧道。Wi-Fi 和有线同时在线时，备用线路变化也会触发核验，无需切换默认出口。退出桌面端后仍会运行。

守护进程根据本机策略核验防护，无需代理控制接口。它不会切换线路或主动关闭代理连接。暂停防护期间不会自动修复。如果系统通知不可用，定时巡检仍会继续。

#### 查看实时拦截日志

先打开菜单栏的**拦截日志…**，再复现连接问题。每条记录对应一个被 Clatch 拦截的出站数据包，重试可能出现多条。用 ⌘F 搜索应用、IP、端口或规则。选中一行即可查看源地址、目标地址、协议、接口、包长、毫秒时间和匹配的 PF 规则。

应用名和 PID 来自当时的本机连接表。只有协议、两端地址和端口都匹配，且进程唯一时，才能关联到进程。短连接、共享套接字或未连接的 UDP 可能显示**未知应用**。代理代发的流量可能显示代理进程。

窗口仅在内存中保留最近 500 条，不保存数据包内容。**停止记录**保留当前列表，防护继续运行。**清空**或关闭窗口会清除记录。如需升级 Clatch Sentinel，请在新版应用的**设置 → 本机组件**中点**升级组件…**。配置中的 `log_denied` 默认开启，若已关闭，需启用并重新应用规则。缺少 `pflog0` 时，可点**启用日志接口…**并授权。接口会保持启用，规则不变。命令行也可用 `sudo clatch pf log --limit 20` 查看原始 PF 日志，范围可能包含其他规则。

[<img src="./assets/desktop/blocks-zh.png" width="640" alt="Mac 实时拦截日志示例，包含应用、IP、端口和规则详情">](./assets/desktop/blocks-zh.png)

#### 管理员授权与 Touch ID

在系统已为 `sudo` 启用苹果 `pam_tid.so` 的 Mac 上，管理员确认修改时，Clatch 会先检查 Touch ID 是否可用。可用时通过系统 `sudo` 策略授权，忽略已有凭据缓存且不延长有效期。实际验证方式取决于本机策略，免密策略可能不弹窗。指纹不可用时（例如合盖且没有可用的外接指纹传感器），Clatch 直接使用 macOS 管理员弹窗。能否通过 Apple Watch 批准取决于系统设置和请求类型。

Clatch 不读取密码或指纹，也不会修改系统认证配置。授权被取消、失败或超时时不会自动重试。重新发起操作时会再次检查可用方式。

| 防护面板 | 直连白名单 |
| :---: | :---: |
| [<img src="./assets/desktop/menu-zh.png" width="360" alt="Mac 后台守护设置示例">](./assets/desktop/menu-zh.png) | [<img src="./assets/desktop/whitelist-zh.png" width="360" alt="Mac 白名单编辑器中的 IPv4 示例条目">](./assets/desktop/whitelist-zh.png) |

<a id="windows"></a>

## 保护 Windows 主机

如果应用通过本机的 HTTP 或 SOCKS 代理联网，可以用 Windows 筛选平台（WFP）检查这台电脑所有接口的出站 IP 流量。Clatch 放行 IPv4 回环网段 `127.0.0.0/8`、IPv6 回环地址 `::1` 和你列出的 IPv4 地址，其余目的地址一律阻断。系统原有的防火墙规则仍然生效。

如果代理使用 TUN 或 VPN 网卡，可以在 `windows.json` 增加可选的 `excluded_interface`，让目的地址规则继续约束其他网卡，同时把该网卡上的流量交给代理处理：

```json
{
  "direct_cidrs": ["203.0.113.10/32"],
  "excluded_interface": {"index": 37, "luid": 123456789}
}
```

两个数值必须同时对应当前的 Windows 网卡。可以从 TUN/VPN 工具或网卡查询命令获取接口索引和 LUID，并一起记录。Clatch 会在 `apply` 和 `verify` 前核对这两个值。如果网卡被删除、重新创建或任一数值发生变化，命令会报错，也不会修改已经安装的规则。省略 `excluded_interface` 会保留旧版的全网卡行为。Fake-IP 网段不会被加入全局直连白名单。

<a id="windows-desktop"></a>

### Windows 图形客户端

Intel 或 AMD 电脑选择 `clatch-desktop-windows-amd64.exe`，Windows on Arm 电脑选择 `clatch-desktop-windows-arm64.exe`。先用 `Get-FileHash -Algorithm SHA256` 计算文件的校验值，与同一[发行版](https://github.com/3Craft/Clatch/releases)的 `SHA256SUMS` 核对，再双击运行。图形客户端可独立运行，无需安装命令行程序。也可[从源码构建](#build)。

| 防护面板 | 直连白名单 |
| :---: | :---: |
| [<img src="./assets/desktop/windows-zh.png" width="360" alt="Windows 防护状态和暂停选项">](./assets/desktop/windows-zh.png) | [<img src="./assets/desktop/windows-list-zh.png" width="360" alt="Windows 白名单搜索、添加和移除条目">](./assets/desktop/windows-list-zh.png) |

> [!WARNING]
> 请在本机应用规则。Windows 没有试用回滚计时器，遗漏例外地址可能立即切断远程连接。空白名单只允许回环流量。

1. 先确认浏览器能通过本机 HTTP 或 SOCKS 代理打开网页。如果只使用 TUN 模式，Clatch 可能在代理接管前拦住发往网站 IP 或 Fake-IP 的数据包。
2. 点**直连名单** 或按 Ctrl+F 打开编辑器。先添加**远端代理服务器的 IPv4 地址**，再添加需要直连的 DNS、DHCP 或局域网服务地址。客户端优先读取 `%LOCALAPPDATA%\Clatch\windows.json`，仅在该文件不存在时才导入可执行文件旁的 `windows.json`。已保存的文件损坏时会提示错误。
3. 搜索地址或网段，选中一行后点**移除所选条目…**。确认后会移除所有完全匹配的条目。按 Ctrl+E 可批量编辑，每行输入一个 IPv4 地址或对齐的 CIDR 网段。切换页面会保留本次修改。
4. 如需放行中国大陆 IPv4 网段的直连流量，点 **GeoIP CN** 旁的**更新…**。首次使用显示“未导入”。确认后，客户端从 V2Fly 下载数据并校验 SHA-256。更新只替换 CN 分组，**移除…**也只移除该分组，均保留手填条目。防护开启时，请确保客户端能通过本机代理访问 GitHub，可在启动前设置 `HTTPS_PROXY`。
5. 修改后点**应用更改…**，核对放行范围并确认。若 Windows 需要提权，客户端会先保存白名单。请在管理员窗口中重新核对列表，再到设置中点**启用保护…**并确认。提权本身不会自动应用规则。
6. 防护面板自动显示核验结果，核验失败时可点**重试**。权限不足时，在设置中点**管理员模式…**。直连名单页的**刷新**会重新读取已保存的列表并核验防护，有未保存的改动时不可用。面板上的直连网段数包含回环网段，已被其他网段覆盖的条目不重复计算。即使应用失败，白名单也可能已保存。请处理错误后重新核验，并测试代理连接。

托盘图标可用时，关闭主窗口后客户端会留在托盘。单击时钟旁的图标可重新打开面板，右键可选择**直连名单**、**拦截日志**、**暂停防护**或**退出客户端**。有未保存的草稿或正在暂停时，退出前需要再次确认。客户端会记住语言和暂停时长，默认时长为 15 分钟。

已核验且无未保存改动时可以暂停防护。确认暂停后临时允许直连，系统的其他防火墙规则仍然有效。收起窗口后计时继续。点**立即恢复**、到期或退出进程都会结束临时 WFP 会话。若提示正在重试恢复，请等待并核对最终状态。

退出应用或重启 Windows 后，已安装的持久规则仍然生效。如果改动导致断网，点**解除保护…**并确认可移除 Clatch 规则，之后应用可在其他防火墙规则允许的范围内直连。配置文件损坏时仍可解除保护，也可使用下文的 [Windows 命令行](#windows-cli)。

#### 查看 Windows 拦截日志

在防护面板点**拦截日志…**，再复现问题。权限不足时，先在面板在设置中点**管理员模式…**，再打开日志。窗口只显示本次订阅期间由 Clatch 筛选器产生的 WFP 拦截事件。用 Ctrl+F 搜索应用、地址、端口或筛选器 ID，选中一行查看详情。系统未提供应用或端口时，窗口显示未知应用或仅显示地址。

窗口仅在内存中保留最近 500 条，**停止记录**保留已有记录，**清空**或关闭窗口会清除记录。若规则已更换，请核验防护后点**重试**。Clatch 不会开启系统级事件收集。Windows 版使用持久 WFP 规则，无需 Mac 版的后台守护开关。

<a id="windows-cli"></a>

### Windows 命令行

在包含 Windows 程序的发行版中，x64 电脑选择 `clatch-windows-amd64.exe`，ARM64 电脑选择 `clatch-windows-arm64.exe`。用 `Get-FileHash -Algorithm SHA256` 计算下载文件的校验值，与 `SHA256SUMS` 中的对应条目比对，再把程序重命名为 `clatch.exe`。发行前可在本仓库用 Go 1.26 或更高版本运行 `go build -o clatch.exe ./cmd/clatch`。

把[示例配置](../deploy/windows/windows.example.json)复制为 `windows.json`，将示例 IP 换成实际代理服务器的 IPv4 地址，并保留表示单个地址的 `/32`。DNS、DHCP 和局域网服务如果需要直连，也要添加相应地址。如果代理使用 TUN 或 VPN 网卡，按上面的格式增加可选的 `excluded_interface`，填写当前网卡的 `index` 和 `luid`。运行 `clatch.exe schema windows` 可以查看配置格式。

> [!WARNING]
> 请在本机控制台应用规则。白名单如果漏了远程管理地址，远程连接可能立即中断。Windows 版没有试用回滚计时器，请保留管理员终端和可执行文件，以便移除规则。

```powershell
.\clatch.exe windows plan --config .\windows.json
# 检查预览后，在管理员 PowerShell 中运行
.\clatch.exe windows apply --config .\windows.json --yes
.\clatch.exe windows verify --config .\windows.json
```

`verify` 会核对已安装的 WFP 规则和配置，实际连通性还需分别测试代理和直连地址。退出命令行后规则仍然生效，重启后由基本筛选引擎（BFE）加载。修改配置后再次运行 `apply`，即可在一个事务中替换规则。要恢复原有的出站规则，在管理员终端运行 `.\clatch.exe windows remove --yes`，即使配置文件丢失也能移除。

<a id="desktop-rollback"></a>

## 升级或回退桌面客户端

### 从应用内更新

从 v0.14.0 起，桌面端可以自行更新。使用更早版本时，请先从 [GitHub Releases](https://github.com/3Craft/Clatch/releases/latest) 手动安装一次。启动时不会自动联网检查更新。

1. 打开**设置 → 检查更新**。页面显示当前版本。发现适合本机的新正式版后，可查看包大小和发行说明。[查看界面示例](./assets/desktop/update-zh.png)
2. 保存直连名单草稿、结束试用并恢复暂停的防护。选择**更新并重启…**，核对版本和文件名，确认**下载并重启**。检查和下载都可以取消。
3. Clatch 对照 GitHub 文件摘要和同版 `SHA256SUMS` 校验下载包，再安装并重启。回到设置页核对版本。安装期间请勿强制退出。更新保留偏好和防护规则。开发版只能检查，正式版不会自动降级。

- **macOS** 从当前用户可写的目录（例如 `~/Applications`）打开完整的 `Clatch.app`。更新会核验签名和应用标识。已使用开发者签名的版本只能更新至同一团队签名的版本。重启后如需升级 CLI 和 Clatch Sentinel，在[防护概览中单独确认](#macos-identity)。
- **Windows** 从可写目录以普通权限运行桌面端。管理员窗口不能安装应用更新。
- **Linux** 请运行已安装的 `/usr/local/bin/clatch-desktop`，通过系统 polkit 对话框授权。辅助程序需要独立访问 `api.github.com` 核验版本。此次更新只替换桌面端、配套工具和桌面资源，保留网关 CLI。

### 手动升级与回退

应用内更新成功后，macOS 和 Windows 会在应用所在目录的 `.clatch-previous-<版本>-*` 子目录中保留上一版。需要回退时，先按下述步骤退出并备份配置，再用保留的应用包或可执行文件恢复原路径。

Linux 请先结束试用并核实网关状态，再使用目标版本的 [Linux 桌面安装脚本](#linux-desktop)更新桌面端与辅助程序。现有网关 CLI 需单独升级。

Windows 客户端将导入的 CN 网段写入与 `direct_cidrs` 同级的可选字段 `geoip_cn`。旧版不识别这个字段。回退前先移除分组并应用更改，或恢复兼容的配置备份并核验已安装的规则。

同一时间只让一个客户端写入配置。切换版本前，完成或取消待处理操作，恢复暂停的防护，再退出当前客户端。避免同时用 CLI 修改策略。备份现有配置和策略，Windows 上还要备份已有的 `%LOCALAPPDATA%\Clatch\windows.json`。保留 Mac 上的 CLI 和已安装的防护。

升级时，核验对应架构的文件，整体替换应用包或可执行文件。保留原有 Windows 配置。在 Mac 上按[标识迁移步骤](#macos-identity)更新。打开客户端后先确认当前策略，再做更改。命令行程序由 `clatch upgrade` 单独升级。

如需回退到旧版界面，请使用 [v0.5.0](https://github.com/3Craft/Clatch/releases/tag/v0.5.0)。

- **Windows** 下载该版本的 `clatch-desktop-windows-amd64.exe` 或 `clatch-desktop-windows-arm64.exe`，用同版 `SHA256SUMS` 核验后，在原 Windows 账号下运行。
- **macOS** 使用 Go 和 Swift 6 命令行工具从标签源码构建旧版 Swift 客户端。该版本所附的 Mac ZIP 未列入其校验清单。在已有 `v0.5.0` 标签的仓库内执行以下命令，将源码解压到单独的目录构建。

```sh
legacy="$(mktemp -d)"
git archive v0.5.0 | tar -x -C "$legacy"
make -C "$legacy" macos-menu
open "$legacy/dist/ClatchMenu.app"
```

在旧版客户端中刷新并验证连接。切换客户端不会还原此前的策略内容，也无需解除防护。

<a id="build"></a>

## 从源码构建

根模块需要 Go 1.26 或更高版本。Linux 和 OpenWrt 的二进制文件内嵌 eBPF 对象。在本机编译该对象需要支持 BPF 目标的 Clang、Linux UAPI 头文件和 `libbpf` 头文件。`make` 默认在 Linux 上使用本机工具，在其他系统使用项目提供的 Debian 容器。可通过 `BPF_MODE=container` 显式指定使用 Docker。

```sh
make                      # 在 dist/ 中生成当前平台的命令行程序
make -j4 linux            # Linux 和 OpenWrt 命令行程序，支持 amd64、arm64、armv7、riscv64
make darwin               # 两种架构的 macOS 命令行程序
make -j4 release-cli      # 八个命令行程序，包含两种 Windows 架构
make help                 # 列出所有构建目标和可配置变量
```

[MyGo 桌面模块](../apps/desktop/README.md#zh-cn)需要 Go 1.27.3 或更高版本。在仓库根目录使用 Unix shell 执行 Make 命令。Mac 打包需要 macOS 和 Apple 命令行工具。

```sh
make linux-desktop        # Linux 网关桌面端，支持 amd64、arm64
make windows-desktop      # Windows 图形客户端，支持 amd64、arm64
make windows              # Windows 命令行和图形客户端
make macos-menu           # 在本机生成 dist/Clatch.app
make macos-packages       # 两个 Mac 桌面 ZIP 包，默认使用临时签名
make -j4 release          # 八个命令行程序、两个 Windows 图形程序和中间清单 SHA256SUMS
```

签名要求和包含全部 14 个文件的最终校验清单见[发布与打包指南](../apps/desktop/README.md#zh-cn)。

<a id="verification"></a>

## 验证与底层工具

- `make verify` 检查根模块，包括代码格式、跨平台 `go vet` 和构建、数据竞争检测、Shell 脚本语法和 CLI JSON 契约。
- `make desktop-verify` 检查桌面模块，包括测试和 macOS、Windows、Linux 三个平台在 amd64 和 arm64 上的交叉构建。`make verify-all` 运行上述两组检查。`make desktop-preview` 在 `dist/previews` 中生成示例界面。这些检查无法证明内核实际拦截效果。
- `bpf`、`nft render`、`pf`、`tproxy` 和 `managed-tun` 等底层子命令可用于高级诊断和自定义网络配置。使用 `clatch bpf` 时，对象路径传入 `-` 即可选择内嵌的 eBPF 对象。
