<div align="center">

<img src="./docs/assets/clatch-mark.svg" width="80" height="80" alt="">

# Clatch

**代理掉线后，Clatch 仍会拦住发往白名单以外地址的直连请求。**

**简体中文** · [English](./README.md)

[![最新版本](https://img.shields.io/github/v/release/3Craft/Clatch?label=release&color=087f74)](https://github.com/3Craft/Clatch/releases/latest)
[![许可证 GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-475569)](./LICENSE)

[选择设备开始安装](#get-started) · [预览桌面客户端](#screenshots) · [阅读完整指南](./docs/guide.zh_CN.md) · [贡献与协作](#contributing)

</div>

---

假设你通过家里的代理网关浏览网页。代理停了，网关的宽带连接却还在。这时如果浏览器尝试直连网站，Clatch 会拦住它。把代理服务器的 IP 加入直连白名单后，代理仍然可以连回自己的服务器。

Clatch 配合你现有的代理使用。在 Linux 和 OpenWrt 上，即使 Clatch 进程退出，内核仍会检查出站流量。在 Mac 上，Clatch 使用系统自带的包过滤器，并在代理切换隧道接口时跟随切换。在 Windows 上，Clatch 检查所有网卡的出站流量。公网 IPv6 流量会被阻断。

<a id="get-started"></a>

## 从你的设备开始

按运行 Clatch 的设备选择安装指南，查看下载和从源码构建的方法。[查看发行版](https://github.com/3Craft/Clatch/releases)

| 装在哪里？ | 保护哪些流量？ | 安装指南 |
| --- | --- | --- |
| 使用 systemd 的 Linux 网关 | 以这台 Debian 或 Ubuntu 主机为网关的设备流量 | [配置 Linux 网关](./docs/guide.zh_CN.md#linux) |
| OpenWrt 路由器 | 经受保护的 WAN 接口离开路由器的流量 | [配置 OpenWrt](./docs/guide.zh_CN.md#openwrt) |
| Mac | 这台 Mac 自身的流量，可选装菜单栏客户端 | [配置 macOS](./docs/guide.zh_CN.md#macos) |
| Windows x64 或 ARM64 | 应用使用本机 HTTP 或 SOCKS 代理时，这台电脑的出站流量 | [图形客户端](./docs/guide.zh_CN.md#windows-desktop) · [命令行](./docs/guide.zh_CN.md#windows-cli) |

> [!TIP]
> 在 Linux systemd 网关或 Mac 上，先预览安装计划。应用配置后，回滚计时器就会启动。等 DNS 解析和 HTTPS 访问都通过检查，再确认安装以保留新规则。

<a id="screenshots"></a>

## 预览桌面客户端

[Windows 客户端](./docs/guide.zh_CN.md#windows-desktop)和 [Mac 菜单栏](./docs/guide.zh_CN.md#macos-menu)都可以查看防护状态、暂停或恢复防护、管理白名单、更新 GeoIP CN 和查看拦截日志。[Windows 白名单](./docs/assets/desktop/windows-list-zh.png)修改后点**应用更改…**，核对放行范围并确认。[Mac 白名单](./docs/assets/desktop/whitelist-zh.png)在确认并授权后立即生效。

| Windows 桌面 | macOS 菜单栏 |
| :---: | :---: |
| [<img src="./docs/assets/desktop/windows-zh.png" width="280" alt="Windows 防护面板显示 WFP 核验状态、白名单和日志入口">](./docs/assets/desktop/windows-zh.png) | [<img src="./docs/assets/desktop/menu-zh.png" width="260" alt="Mac 菜单栏显示包过滤器状态、代理接口和暂停选项">](./docs/assets/desktop/menu-zh.png) |

预览使用示例数据。另见[桌面端构建指南](./apps/desktop/README.md#zh-cn)和[客户端升级与回退](./docs/guide.zh_CN.md#desktop-rollback)。

## 装好后怎么检查

在 Windows 防护面板查看核验结果，或运行 `clatch windows verify --config windows.json`，即可核对已安装的规则。Linux、OpenWrt 和 macOS 的检查命令如下。

| 想查什么？ | 运行命令 |
| --- | --- |
| 防护生效了吗？ | `clatch status` |
| 按当前规则，这个 IP 可以直连吗？ | `clatch explain 1.1.1.1 --live` |
| DNS 解析和 HTTPS 访问正常吗？ | `clatch health` |

在 Linux、OpenWrt 或 macOS 上放行地址时，见[管理直连白名单](./docs/guide.zh_CN.md#whitelist)。升级、故障排查和源码构建步骤都在[安装与运维指南](./docs/guide.zh_CN.md)中。

<a id="contributing"></a>

## 贡献与协作

照着指南操作，却在某一步卡住了？欢迎[提交 Issue](https://github.com/3Craft/Clatch/issues/new/choose)，选择故障报告、功能建议、文档反馈或使用问题。想直接动手改进 Clatch，可以先看[贡献指南](./CONTRIBUTING.md#zh-cn)和 [PR 模板](./.github/PULL_REQUEST_TEMPLATE.md)。

- **连接问题**：Clatch 装在哪台设备上？应用怎么连接代理？代理掉线后，你希望哪些连接还能用，哪些应该被拦截？
- **桌面客户端**：说明在 Windows 还是 macOS 上测试，附上操作步骤和使用示例数据的截图。
- **文档与翻译**：贴出具体章节的链接，告诉我们哪一步容易误解，以及怎样写更清楚。

### 感谢贡献者

<!-- contributors:start -->
截至 **2026 年 12 月 14 日**，Clatch 已合并 **3 位贡献者**提交的 **[22 个 PR](https://github.com/3Craft/Clatch/pulls?q=is%3Apr+is%3Amerged)**。鼠标悬停在头像上可查看合并数量，点击头像可访问作者的 GitHub 主页。

<p>
  <a href="https://github.com/ArnonEnbar"><img src="https://avatars.githubusercontent.com/u/283584785?v=4" width="56" height="56" alt="ArnonEnbar，10 个已合并 PR" title="ArnonEnbar · 10 个已合并 PR"></a>
  <a href="https://github.com/justdn"><img src="https://avatars.githubusercontent.com/u/8037149?v=4" width="56" height="56" alt="justdn，10 个已合并 PR" title="justdn · 10 个已合并 PR"></a>
  <a href="https://github.com/ignize9527"><img src="https://avatars.githubusercontent.com/u/37411538?v=4" width="56" height="56" alt="ignize9527，2 个已合并 PR" title="ignize9527 · 2 个已合并 PR"></a>
</p>
<!-- contributors:end -->
