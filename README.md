<div align="center">

<img src="./docs/assets/clatch-mark.svg" width="80" height="80" alt="">

# Clatch

**If your proxy goes offline, Clatch blocks direct connections to destinations outside your whitelist.**

[简体中文](./README.zh_CN.md) · **English**

[![Latest release](https://img.shields.io/github/v/release/3Craft/Clatch?label=release&color=087f74)](https://github.com/3Craft/Clatch/releases/latest)
[![License: GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-475569)](./LICENSE)

[Get started](#get-started) · [Desktop previews](#screenshots) · [Read the guide](./docs/guide.md) · [Contribute](#contributing)

</div>

---

Suppose your browser uses a proxy on your home gateway. If the proxy stops, the gateway may still have a working internet connection. Clatch blocks an attempt to reach the website directly. It can still let the proxy connect to its own server if you’ve added that server’s IP to the direct whitelist.

Clatch works alongside your existing proxy. On Linux and OpenWrt, the kernel checks outgoing traffic even if the Clatch process exits. On a Mac, Clatch uses the built-in packet filter and follows the proxy tunnel when its interface changes. On Windows, it filters outbound packets across all interfaces. Public IPv6 traffic is blocked.

<a id="get-started"></a>

## Get started on your device

Choose the guide for the machine that will run Clatch. Each guide covers the available downloads and how to build from source. [Browse releases](https://github.com/3Craft/Clatch/releases)

| Where will it run? | What will it protect? | Setup |
| --- | --- | --- |
| Linux gateway with systemd | Devices that use your Debian or Ubuntu machine as their gateway | [Set up a Linux gateway](./docs/guide.md#linux) · [Desktop app](./docs/guide.md#linux-desktop) |
| OpenWrt router | Traffic leaving the router through a protected WAN interface | [Set up OpenWrt](./docs/guide.md#openwrt) |
| Mac | Traffic from the Mac itself, with an optional desktop app | [Set up macOS](./docs/guide.md#macos) |
| Windows x64 or ARM64 | This PC’s outgoing traffic when apps use a local HTTP or SOCKS proxy | [Desktop app](./docs/guide.md#windows-desktop) · [Command line](./docs/guide.md#windows-cli) |

For dual-WAN routers with external Mihomo, see [reconnecting TCP after a WAN change](./docs/openwrt-reconnect.md). The optional watcher leaves route selection and guard settings unchanged.

> [!TIP]
> On a Linux systemd gateway or Mac, review the install plan first. When you apply it, a rollback timer starts. Check that DNS and HTTPS work before you confirm and keep the new rules.

<a id="screenshots"></a>

## Desktop previews

[macOS](./docs/guide.md#macos-menu), [Windows](./docs/guide.md#windows-desktop) and [Linux single-arm gateways](./docs/guide.md#linux-desktop) share one desktop interface. Verify protection, test a connection or pause from **Overview**. Check an IP or a TCP or UDP connection under **Protection**. **Direct list** changes take effect after confirmation and authorization on Mac and Linux. Windows keeps a draft until you review and confirm **Apply changes…**.

| macOS overview | Windows direct list | Linux gateway |
| :---: | :---: | :---: |
| [<img src="./docs/assets/desktop/macos-en.png" width="320" alt="macOS overview">](./docs/assets/desktop/macos-en.png) | [<img src="./docs/assets/desktop/windows-list-en.png" width="320" alt="Windows direct list">](./docs/assets/desktop/windows-list-en.png) | [<img src="./docs/assets/desktop/linux-en.png" width="320" alt="Linux gateway">](./docs/assets/desktop/linux-en.png) |

Previews use sample data and show application content only. The OS supplies window controls. See the [desktop build guide](./apps/desktop/README.md).

From v0.14.0, choose **Settings → Check for updates** to [install a newer desktop release and restart](./docs/guide.md#desktop-rollback). Install a current release manually once if you are on an older version.

On Mac and Windows, group **Block log** events by app and connection, inspect the individual events or check the current policy. Preview which addresses retain another grant before removing a direct entry or stopping a node sync.

On macOS, **Clatch Sentinel** gives the app read-only access to protection status, the direct list and block logs. [Update the CLI and Clatch Sentinel](./docs/guide.md#macos-identity) separately from the desktop app in **Overview**.

## Check a connection

On Windows, check the protection panel or run `clatch windows verify --config windows.json` to check the installed rules. On Linux, OpenWrt or macOS, use the following commands.

| Question | Command |
| --- | --- |
| Is protection active? | `clatch status` |
| Do the current rules let me reach this IP directly? | `clatch explain 1.1.1.1 --live` |
| Would the LAN DNS guard block this query on en0? | `clatch explain 192.168.1.1 --proto udp --port 53 --interface en0` |
| Are DNS and HTTPS working? | `clatch health` |

To change direct destinations on Linux, OpenWrt or macOS, see [manage the direct whitelist](./docs/guide.md#whitelist). For upgrades, diagnostics and source builds, see the [installation and operations guide](./docs/guide.md).

<a id="contributing"></a>

## Contributing

Found a setup step that doesn't work on your device? [Open an issue](https://github.com/3Craft/Clatch/issues/new/choose) to report a bug, suggest a feature, flag a documentation problem or ask a question. To submit a fix, see the [contributing guide](./CONTRIBUTING.md) and [PR template](./.github/PULL_REQUEST_TEMPLATE.md).

- **Connection problems:** Tell us which device runs Clatch, how apps reach the proxy and which connections you expected to work when the proxy went offline.
- **Desktop changes:** Include the steps you took and a screenshot with sample data. Note whether you tested on Windows, macOS or Linux.
- **Guides and translations:** Link to the exact step and suggest wording that would have helped you.

### Thanks to our contributors

<!-- contributors:start -->
As of **2026-12-30**, **3 authors** contributed **46 [merged PRs](https://github.com/3Craft/Clatch/pulls?q=is%3Apr+is%3Amerged)**. Hover over a photo for the count or select it to visit the author's GitHub profile.

<p>
  <a href="https://github.com/justdn"><img src="https://avatars.githubusercontent.com/u/8037149?v=4" width="56" height="56" alt="justdn, 31 merged PRs" title="justdn · 31 merged PRs"></a>
  <a href="https://github.com/ArnonEnbar"><img src="https://avatars.githubusercontent.com/u/283584785?v=4" width="56" height="56" alt="ArnonEnbar, 10 merged PRs" title="ArnonEnbar · 10 merged PRs"></a>
  <a href="https://github.com/ignize9527"><img src="https://avatars.githubusercontent.com/u/37411538?v=4" width="56" height="56" alt="ignize9527, 5 merged PRs" title="ignize9527 · 5 merged PRs"></a>
</p>
<!-- contributors:end -->
