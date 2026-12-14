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
| Linux gateway with systemd | Devices that use your Debian or Ubuntu machine as their gateway | [Set up a Linux gateway](./docs/guide.md#linux) |
| OpenWrt router | Traffic leaving the router through a protected WAN interface | [Set up OpenWrt](./docs/guide.md#openwrt) |
| Mac | Traffic from the Mac itself, with an optional menu bar app | [Set up macOS](./docs/guide.md#macos) |
| Windows x64 or ARM64 | This PC’s outgoing traffic when apps use a local HTTP or SOCKS proxy | [Desktop app](./docs/guide.md#windows-desktop) · [Command line](./docs/guide.md#windows-cli) |

> [!TIP]
> On a Linux systemd gateway or Mac, review the install plan first. When you apply it, a rollback timer starts. Check that DNS and HTTPS work before you confirm and keep the new rules.

<a id="screenshots"></a>

## Desktop previews

The [Windows app](./docs/guide.md#windows-desktop) and [Mac menu bar](./docs/guide.md#macos-menu) both let you check status, pause or resume protection, manage the whitelist, update GeoIP CN and view the block log. In the [Windows editor](./docs/assets/desktop/windows-list-en.png), choose **Apply changes…** to review the allowed networks and confirm. In the [Mac editor](./docs/assets/desktop/whitelist-en.png), changes take effect after confirmation and authorization.

| Windows desktop | macOS menu bar |
| :---: | :---: |
| [<img src="./docs/assets/desktop/windows-en.png" width="280" alt="Windows protection panel with WFP status, whitelist and block log controls">](./docs/assets/desktop/windows-en.png) | [<img src="./docs/assets/desktop/menu-en.png" width="260" alt="Mac packet filter status, proxy interface and pause controls">](./docs/assets/desktop/menu-en.png) |

These previews use sample data. See the [desktop build guide](./apps/desktop/README.md) and [upgrade or roll back the app](./docs/guide.md#desktop-rollback).

## Check a connection

On Windows, check the protection panel or run `clatch windows verify --config windows.json` to check the installed rules. On Linux, OpenWrt or macOS, use the following commands.

| Question | Command |
| --- | --- |
| Is protection active? | `clatch status` |
| Do the current rules let me reach this IP directly? | `clatch explain 1.1.1.1 --live` |
| Are DNS and HTTPS working? | `clatch health` |

To change direct destinations on Linux, OpenWrt or macOS, see [manage the direct whitelist](./docs/guide.md#whitelist). For upgrades, diagnostics and source builds, see the [installation and operations guide](./docs/guide.md).

<a id="contributing"></a>

## Contributing

Found a setup step that doesn't work on your device? [Open an issue](https://github.com/3Craft/Clatch/issues/new/choose) to report a bug, suggest a feature, flag a documentation problem or ask a question. To submit a fix, see the [contributing guide](./CONTRIBUTING.md) and [PR template](./.github/PULL_REQUEST_TEMPLATE.md).

- **Connection problems:** Tell us which device runs Clatch, how apps reach the proxy and which connections you expected to work when the proxy went offline.
- **Desktop changes:** Include the steps you took and a screenshot with sample data. Note whether you tested on Windows or macOS.
- **Guides and translations:** Link to the exact step and suggest wording that would have helped you.

### Thanks to our contributors

<!-- contributors:start -->
As of **2026-12-14**, **3 authors** contributed **22 [merged PRs](https://github.com/3Craft/Clatch/pulls?q=is%3Apr+is%3Amerged)**. Hover over a photo for the count or select it to visit the author's GitHub profile.

<p>
  <a href="https://github.com/ArnonEnbar"><img src="https://avatars.githubusercontent.com/u/283584785?v=4" width="56" height="56" alt="ArnonEnbar, 10 merged PRs" title="ArnonEnbar · 10 merged PRs"></a>
  <a href="https://github.com/justdn"><img src="https://avatars.githubusercontent.com/u/8037149?v=4" width="56" height="56" alt="justdn, 10 merged PRs" title="justdn · 10 merged PRs"></a>
  <a href="https://github.com/ignize9527"><img src="https://avatars.githubusercontent.com/u/37411538?v=4" width="56" height="56" alt="ignize9527, 2 merged PRs" title="ignize9527 · 2 merged PRs"></a>
</p>
<!-- contributors:end -->
