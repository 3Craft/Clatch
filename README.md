<div align="center">

<img src="./docs/assets/clatch-mark.svg" width="80" height="80" alt="">

# Clatch

**If your proxy goes offline, Clatch blocks direct connections to destinations outside your whitelist.**

[简体中文](./README.zh_CN.md) · **English**

[![Latest release](https://img.shields.io/github/v/release/3Craft/Clatch?label=release&color=087f74)](https://github.com/3Craft/Clatch/releases/latest)
[![License: GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-475569)](./LICENSE)

[Get started](#get-started) · [See the Mac app](#screenshots) · [Read the guide](./docs/guide.md)

</div>

---

Suppose your browser uses a proxy on your home gateway. If the proxy stops, the gateway may still have a working internet connection. Clatch blocks an attempt to reach the website directly. It can still let the proxy connect to its own server if you’ve added that server’s IP to the direct whitelist.

Clatch works alongside your existing proxy. On Linux and OpenWrt, the kernel checks outgoing traffic even if the Clatch process exits. On a Mac, Clatch uses the built-in packet filter and follows the proxy tunnel when its interface changes. Public IPv6 traffic is blocked.

<a id="get-started"></a>

## Get started on your device

Download the command-line tool for your device from the [latest release](https://github.com/3Craft/Clatch/releases/latest). Choose the guide for the machine that will run Clatch.

| Where will it run? | What will it protect? | Setup |
| --- | --- | --- |
| Linux gateway with systemd | Devices that use your Debian or Ubuntu machine as their gateway | [Set up a Linux gateway](./docs/guide.md#linux) |
| OpenWrt router | Traffic leaving the router through a protected WAN interface | [Set up OpenWrt](./docs/guide.md#openwrt) |
| Mac | Traffic from the Mac itself, with an optional menu bar app | [Set up macOS](./docs/guide.md#macos) |
| Windows x64 or ARM64 | The host's outgoing IP traffic when applications use a local HTTP or SOCKS proxy | [Set up Windows](./docs/guide.md#windows) |

> [!TIP]
> On a Linux systemd gateway or Mac, review the install plan first. When you apply it, a rollback timer starts. Check that DNS and HTTPS work before you confirm and keep the new rules.

<a id="screenshots"></a>

## A look at the Mac app

Click the shield in the menu bar to see whether protection is active, which tunnel Clatch is using, and which addresses may connect directly. The optional app is built from source. [Build the menu bar app](./docs/guide.md#macos-menu)

| Guard status | Direct whitelist |
| :---: | :---: |
| [<img src="./macos/ClatchMenu/preview.png" width="260" alt="Menu showing a healthy packet filter and the active utun2 proxy interface">](./macos/ClatchMenu/preview.png) | [<img src="./macos/ClatchMenu/whitelist.png" width="360" alt="Whitelist editor with a search field and three example IPv4 entries">](./macos/ClatchMenu/whitelist.png) |

## Check a connection

On Windows, check the installed guard with `clatch windows verify --config windows.json`. On Linux, OpenWrt or macOS, use the following commands.

| Question | Command |
| --- | --- |
| Is protection active? | `clatch status` |
| Do the current rules let me reach this IP directly? | `clatch explain 1.1.1.1 --live` |
| Are DNS and HTTPS working? | `clatch health` |

To change which destinations are allowed, see [manage the direct whitelist](./docs/guide.md#whitelist). For upgrades, diagnostics and source builds, see the [installation and operations guide](./docs/guide.md).
