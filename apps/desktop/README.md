# Clatch desktop

[简体中文](#zh-cn) · [Mac setup](../../docs/guide.md#macos-menu) · [Linux setup](../../docs/guide.md#linux-desktop) · [Windows setup](../../docs/guide.md#windows-desktop) · [Upgrade and rollback](../../docs/guide.md#desktop-rollback)

The desktop module pins [MyGo](https://mygo.run/) in [go.mod](go.mod) and uses the checkout's root module through a relative `replace`. Keep both modules in place. The CLI, gateway builds and root tests do not require MyGo. The Makefile and CI set `GOWORK=off` so a local workspace cannot change this dependency boundary.

| Change | Start here |
| --- | --- |
| Native startup, window and tray lifecycle | [Linux](main_linux.go), [macOS](main_darwin.go), [Windows](main_windows.go), [shell](internal/shell), [Windows notification area](internal/wintray) |
| Layout, accessibility labels, English and Simplified Chinese | [Views](internal/ui), [messages](internal/i18n) |
| Validation, confirmations, session state and worker completion | [Shared controller](../../internal/client) |
| Desktop updates, asset checks and installation | [Release verification](../../internal/desktopupdate), [update state](../../internal/client/update.go), [platform installers](internal/updater), [Linux helper](../../internal/client/linuxcli/update_linux.go) |
| Privileged operations and preferences | [Linux gateway adapter](../../internal/client/linuxcli), [polkit helper](../../cmd/clatch-desktop-helper), [macOS CLI adapter](../../internal/client/maccli), [Windows adapter](../../internal/client/winhost) |
| CLI entry point, commands and example wire data | [Entry point](../../cmd/clatch), [commands](../../internal/cli), [contract fixtures](../../testdata/contracts) |

[One MyGo window](internal/ui/navigation.go) hosts Overview, Direct list, Diagnostics, Settings and Setup. MyGo provides native controls, title bar insets, dragging, themes, notifications and login integration. Linux and Mac use its tray API. Windows retains its Explorer recovery code. Keep firewall operations out of the views.

Linux starts as a desktop user. Passive reads never launch pkexec. Explicit operations use the root-owned helper and a fixed command set. The bundled installer and the installed gateway CLI have separate paths. On Linux and Mac a read-only preview precedes installation, and a separate confirmation keeps the timed trial. Update the adapters, helpers and CLI together.

On macOS, the packaged app pins the installer and both signed tools at build time. **Install CLI and Clatch Sentinel…** requests one administrator authorization. The installer verifies Clatch Sentinel before completing the installation. A standalone development binary cannot install components. [Clatch Sentinel](../../cmd/clatch-reader) starts on demand and gives the designated local account read-only access to protection status, the direct list, setup previews, IP lookups and live block logs. Guard changes call the installed CLI after administrator authorization. The separate, confirmed interface action uses the system ifconfig to enable pflog0. On Windows, the adapter calls [winguard](../../internal/winguard) in process. The Windows editor keeps custom rows and the optional GeoIP CN snapshot in one draft. Downloading and verifying a snapshot leaves WFP unchanged until the user confirms the combined plan. The Windows log subscribes to WFP events while open and checks the filter IDs against Clatch’s outbound filters. The controller sends results back to the UI thread. The tray and all windows share that controller.

[Product identifiers](../../internal/identity/identity.go) share the `work.ontology.clatch` prefix. The menu bundle and preferences use `.menu`. Clatch Sentinel keeps the executable name `clatch-reader` and uses `.reader` for its signing identifier and launchd job. The standalone signed CLI uses `.cli`. The `.watch` job runs the CLI. New PF configurations use `.guard`. The Windows MyGo package uses `.desktop` while retaining the publisher, configuration path and WFP identifiers. See [upgrading existing Macs](../../docs/guide.md#macos-identity).

## Develop and check

The [archived interaction prototype](../../docs/gui/) (in Chinese) lets you explore connection failures, permission errors and trial rollback offline. For current layouts, use `make desktop-preview`.

Use Go 1.27.3 or newer for the desktop module. In the repository root, use `make desktop-verify` for the desktop module or `make verify-all` for both modules. On macOS, Linux or Windows, run the app for development from this directory with `go run .` and `GOWORK=off`. A development launch can access live system state. Use the fixture tests for offline previews.

From the repository root, `make desktop-preview` renders sample views in both languages under `dist/previews`. Inspect these before updating [the guide images](../../docs/assets/desktop). For desktop updates, compare `settings`, `update` and `downloading`. Check administrator prompts, tray behavior, pause expiry and actual PF or WFP enforcement separately on isolated target hosts. Keep a local recovery console available.

For a live check, run `CLATCH_TEST_RELEASE_DOWNLOAD=1 go test -count=1 -v -run '^TestPublishedDesktopRelease$' ./internal/desktopupdate` at the repository root. This downloads and verifies the latest stable package for the host in memory. It never installs or launches the package.

For a read-only subscription check, run the `internal/winguard` test `TestReadOnlyWFPSubscription` with `CLATCH_TEST_WFP_SUBSCRIPTION=1` in an elevated Windows session. It discards all events and checks attachment and cancellation without installing rules.

### Reproduce the privileged tests

These opt-in tests change live protection. Run them only in a disposable VM from its local console. Build the target package with `go test -c` from the root module and transfer the test executable before disconnecting the guest. Set each flag only for that test process.

| Guest | Test and prerequisites |
| --- | --- |
| macOS | [TestIsolatedMacLifecycle](../../internal/client/maccli/live_darwin_test.go) requires root, `CLATCH_TEST_MACOS_LIVE=isolated-vm`, a trusted CLI and a healthy `work.ontology.clatch.menu.lab` installation with exactly `192.0.2.12/32` and `198.51.100.0/24`. The test checks changes, independent reads, pause and resume. |
| macOS | [TestIsolatedBlockLog](../../internal/macreader/live_darwin_test.go) requires root, `CLATCH_TEST_MACOS_LIVE=isolated-vm`, `CLATCH_TEST_LOG_CONFIG` pointing to the active configuration, `pflog0` and a host-only private LAN peer in `CLATCH_TEST_LOG_PEER` with port 853 blocked by `deny_lan_dns`. |
| Windows | [TestWindowsGuardLive](../../internal/client/winhost/live_windows_test.go) requires administrator rights, `CLATCH_TEST_WINDOWS_LIVE=isolated-vm`, no connected interfaces and no existing Clatch rules. It checks early recovery, expiry, abrupt process exit and cleanup. |

Use a standard user session to check the actual authorization dialog and its cancel path separately. An elevated test cannot establish that the dialog appeared. Check status after switching clients and after every failed operation.

## CI and release runners

In `3Craft/Clatch`, pushes to `main` and human-authored PRs from branches in this repository use dedicated runners with local Go caches. Fork and bot PRs use GitHub-hosted runners.

| Self-hosted CI runner | Prerequisites |
| --- | --- |
| `Linux`, `X64`, `clatch-linux` | Preinstall the [CI build and desktop dependencies](../../.github/workflows/ci.yml), including Clang, BPF headers, GTK 4, Xvfb and `dbus-run-session`. The runner has no sudo access. |
| `Windows`, `X64`, `clatch-windows` | Use a non-administrator service account with Git and PowerShell 7. |
| `macOS`, `ARM64`, `clatch-macos` | Also builds and signs macOS packages for `v*` tags. |

The elevated `TestWFPAbortedTransaction` runs separately on GitHub-hosted Windows. For tagged releases, GitHub-hosted Linux still builds the Linux and Windows artifacts and publishes the release.

Keep **Require approval for all outside collaborators** enabled. Review workflow changes and code executed by the build before approving a fork. A PR can change its own workflow, so the routing expression alone cannot protect the host. Use a dedicated unprivileged account with no personal credentials or access to other runners' workspaces. Keep signing credentials in GitHub secrets.

## Package a release

Run Make targets from the repository root with a clean output directory and the intended `VERSION`. The [release workflow](../../.github/workflows/release.yml) runs on `v*` tags. Linux runners build four Linux CLIs, two Linux desktop archives, two Windows CLIs and two Windows apps. A Mac runner builds both Darwin CLIs and two Mac archives. Only the final job publishes.

- `make linux-desktop` builds amd64 and arm64 tarballs, each containing the graphical client, helper, same-version CLI with embedded BPF, desktop entry, icon and installation script. It uses the Linux CLI build prerequisites.
- `make windows-desktop` uses [the pinned MyGo packager](packaging/windows/package.sh) in a temporary directory to embed the application icon, version and DPI manifest. The workflow does not apply Authenticode signatures.
- On macOS, `make darwin` builds and signs both CLI binaries. `make macos-menu` creates the host's app bundle. `make macos-packages` creates separate arm64 and amd64 ZIPs. [The packager](packaging/macos/package.sh) defaults to ad hoc signing (`-adhoc`). Setting only `MACOS_SIGN_IDENTITY` produces `-unnotarized`. Supplying a Developer ID Application identity and `MACOS_NOTARY_PROFILE` submits each CLI and app separately. Both require acceptance. Only the app is stapled and validated. CLI filenames stay unchanged. Cross-compiling on another OS skips Mac signing.
- The [self-hosted macOS job](packaging/macos/release.sh) needs all six secrets below for notarization. With none, it labels both archives `-adhoc` and discloses this in the release notes. Incomplete configuration, signing errors or notarization failures stop publication.

| GitHub secrets | Purpose |
| --- | --- |
| `MACOS_CERTIFICATE_P12_BASE64`, `MACOS_CERTIFICATE_PASSWORD`, `MACOS_SIGN_IDENTITY` | Import the Developer ID Application certificate and private key into a temporary keychain and select the identity. |
| `MACOS_APPLE_ID`, `MACOS_APP_PASSWORD`, `MACOS_TEAM_ID` | Authenticate to Apple's notary service with an app-specific password. |

For a local check, stage only the 14 finished assets together in `dist/`. Run `make finalize-release MACOS_ZIP_SUFFIX=-adhoc` for ad hoc archives or `make finalize-release MACOS_ZIP_SUFFIX=` for notarized archives, then `make verify-checksums`. This hashes the final files without rebuilding. The intermediate manifest from `make release` excludes Mac applications.

<a id="zh-cn"></a>

## Clatch 桌面端

[Mac 使用指南](../../docs/guide.zh_CN.md#macos-menu) · [Linux 使用指南](../../docs/guide.zh_CN.md#linux-desktop) · [Windows 使用指南](../../docs/guide.zh_CN.md#windows-desktop) · [客户端升级与回退](../../docs/guide.zh_CN.md#desktop-rollback)

桌面模块在 [go.mod](go.mod) 中固定 [MyGo](https://mygo.run/) 版本，通过相对路径 `replace` 引用仓库根模块。请保留完整的仓库目录。命令行、网关构建和根模块测试都可以独立运行。Makefile 和 CI 使用 `GOWORK=off`，避免本机工作区改变模块依赖。

| 修改内容 | 代码入口 |
| --- | --- |
| 程序启动、窗口与托盘的生命周期 | [Linux](main_linux.go)、[macOS](main_darwin.go)、[Windows](main_windows.go)、[窗口管理](internal/shell)、[Windows 通知区域](internal/wintray) |
| 界面布局、辅助功能标签和中英文文案 | [视图](internal/ui)、[文案](internal/i18n) |
| 输入校验、操作确认、会话状态和异步结果 | [共享控制器](../../internal/client) |
| 桌面端更新、发行包校验与安装 | [发行版校验](../../internal/desktopupdate)、[更新状态](../../internal/client/update.go)、[平台安装器](internal/updater)、[Linux 辅助程序](../../internal/client/linuxcli/update_linux.go) |
| 需要权限的操作和偏好设置 | [Linux 网关适配器](../../internal/client/linuxcli)、[polkit 辅助程序](../../cmd/clatch-desktop-helper)、[macOS CLI 适配器](../../internal/client/maccli)、[Windows 适配器](../../internal/client/winhost) |
| CLI 入口、命令实现和数据示例 | [入口](../../cmd/clatch)、[命令](../../internal/cli)、[契约样本](../../testdata/contracts) |

[同一个 MyGo 窗口](internal/ui/navigation.go)承载防护概览、直连名单、诊断、设置和启用向导。窗口按钮、标题栏避让、拖动、主题、通知和登录启动沿用框架能力。Linux 与 Mac 使用 MyGo 托盘，Windows 保留 Explorer 重启后的图标恢复逻辑。

Linux 桌面端以普通用户运行，自动读取不触发授权。只有明确操作才会通过 pkexec 调用 root 持有的辅助程序，命令和路径固定。包内安装工具和已安装网关 CLI 使用不同路径。Linux 与 Mac 先只读预览安装计划，再确认试用，保留时另行确认。升级时需配套更新 CLI、桌面端和辅助程序。

视图只负责交互。Mac 打包时将安装器和两个已签名组件的摘要写入应用。点**安装 CLI 和 Clatch Sentinel…** 后只需一次管理员授权，安装器会在确认 Clatch Sentinel 可用后完成安装。单独运行开发版二进制文件无法安装组件。[Clatch Sentinel（哨兵）](../../cmd/clatch-reader) 按需启动，仅向安装时指定的本机账户提供只读查询，包括防护状态、直连名单、安装预览、IP 查询和实时拦截记录。修改防护时经管理员授权调用已安装的 CLI。启用 pflog0 接口需单独确认并授权调用系统 ifconfig。Windows 适配器在进程内调用 [winguard](../../internal/winguard)。Windows 白名单草稿分开保存自定义条目和可选的 GeoIP CN 网段，下载校验后仍需确认应用才会修改 WFP。Windows 日志窗口打开时订阅 WFP 事件，按筛选器 ID 核对 Clatch 出站规则。托盘和所有窗口共用一个控制器，由控制器把异步结果送回界面线程。

[产品标识](../../internal/identity/identity.go)统一使用 `work.ontology.clatch` 前缀。菜单应用和偏好域使用 `.menu`。Clatch Sentinel 的可执行文件名仍为 `clatch-reader`，签名标识和 launchd 任务沿用 `.reader`。独立命令行程序签名使用 `.cli`。后台任务 `.watch` 负责运行 CLI。新配置的 PF 锚点使用 `.guard`。Windows MyGo 打包标识使用 `.desktop`，发布者、配置路径和 WFP 标识保持不变。详见[升级已有 Mac 安装](../../docs/guide.zh_CN.md#macos-identity)。

### 开发与检查

[早期交互原型](../../docs/gui/)可离线演示连接失败、权限不足和试用回滚。预览当前界面请使用 `make desktop-preview`。

桌面端需要 Go 1.27.3 或更高版本。在仓库根目录运行 `make desktop-verify` 检查桌面模块，或运行 `make verify-all` 检查两个模块。在 macOS、Linux 或 Windows 上开发时，设置 `GOWORK=off` 后可在本目录运行 `go run .`。开发版能访问真实系统状态，离线预览请使用测试样本。

在仓库根目录运行 `make desktop-preview`，会在 `dist/previews` 生成中英文示例界面。更新[指南配图](../../docs/assets/desktop)前请检查预览。修改桌面端更新流程时，请对照 `settings`、`update` 和 `downloading` 三种状态。管理员授权、托盘、暂停到期和 PF 或 WFP 的实际拦截效果需要在隔离的目标系统上另行验证，并保留本机恢复终端。

在仓库根目录运行 `CLATCH_TEST_RELEASE_DOWNLOAD=1 go test -count=1 -v -run '^TestPublishedDesktopRelease$' ./internal/desktopupdate` 可联网检查最新正式版。此测试仅下载并在内存中校验适合本机的包，不安装或启动应用。

如需只读检查订阅，在 Windows 管理员会话中设置 `CLATCH_TEST_WFP_SUBSCRIPTION=1`，运行 `internal/winguard` 下的 `TestReadOnlyWFPSubscription`。测试只检查订阅与取消，丢弃所有事件，不安装规则。

### 复现需要系统权限的测试

以下测试会实际更改防护，只能在可丢弃虚拟机的本机控制台运行。先在根模块用 `go test -c` 编译目标包，把测试程序传到副本后断开外部网络。环境变量只对本次测试进程生效。

| 系统 | 测试与前提条件 |
| --- | --- |
| macOS | [TestIsolatedMacLifecycle](../../internal/client/maccli/live_darwin_test.go) 需要 root、`CLATCH_TEST_MACOS_LIVE=isolated-vm` 和受信任的 CLI。测试锚点 `work.ontology.clatch.menu.lab` 必须已正常启用，策略仅含 `192.0.2.12/32` 和 `198.51.100.0/24`。测试核对增删、重新读取、暂停和恢复。 |
| macOS | [TestIsolatedBlockLog](../../internal/macreader/live_darwin_test.go) 需要 root、`CLATCH_TEST_MACOS_LIVE=isolated-vm` 和 `pflog0`。用 `CLATCH_TEST_LOG_CONFIG` 指定当前配置，`CLATCH_TEST_LOG_PEER` 指定仅主机测试网络内的私有 IPv4 地址及 853 端口，须由 `deny_lan_dns` 拦截。 |
| Windows | [TestWindowsGuardLive](../../internal/client/winhost/live_windows_test.go) 需要管理员权限和 `CLATCH_TEST_WINDOWS_LIVE=isolated-vm`，所有非回环网卡均须断开，且没有已安装的 Clatch 规则。测试核对提前恢复、自动到期、进程突然退出和规则清理。 |

另用普通用户会话检查系统授权弹窗及取消操作。已提权的测试无法证明实际弹出了授权框。切换客户端或操作失败后，都要重新核验系统状态。

### 持续集成和发布

`3Craft/Clatch` 的 `main` 推送和用户从本仓库分支发起的 PR 使用专用自建 Runner，各自保留本机 Go 缓存。外部 fork 和机器人发起的 PR 使用 GitHub 托管机。

| 自建 CI Runner 标签 | 环境要求 |
| --- | --- |
| `Linux`、`X64`、`clatch-linux` | 预装 [CI 构建和桌面测试依赖](../../.github/workflows/ci.yml)，包括 Clang、BPF 头文件、GTK 4、Xvfb 和 `dbus-run-session`。运行账户没有 sudo 权限。 |
| `Windows`、`X64`、`clatch-windows` | 使用非管理员服务账户，预装 Git 和 PowerShell 7。 |
| `macOS`、`ARM64`、`clatch-macos` | 同时负责 `v*` 标签的 macOS 打包与签名。 |

需要提权的 `TestWFPAbortedTransaction` 单独在 GitHub 托管 Windows 上执行。标签发布时，Linux 和 Windows 产物的构建以及最终发布仍在 GitHub 托管 Linux 上执行。

保持开启 **Require approval for all outside collaborators**。批准外部 PR 前，检查工作流及构建中执行的代码。PR 可以修改自身的工作流，仅靠分流表达式无法保护主机。使用独立的低权限账户，不存放个人凭据，不允许访问其他 Runner 的工作目录。签名凭据保存在 GitHub Secrets 中。

### 打包与发布

在仓库根目录执行 Make 命令，使用干净的输出目录和目标 `VERSION`。[发布工作流](../../.github/workflows/release.yml)由 `v*` 标签触发，在 Linux 上构建四个 Linux CLI、两个 Linux 桌面压缩包、两个 Windows CLI 和两个 Windows 图形程序，在 Mac 上构建两个 Darwin CLI 和两个 Mac 压缩包。最后一个任务统一发布。

- `make linux-desktop` 使用 Linux CLI 的构建环境生成 amd64、arm64 两个压缩包，内含桌面端、辅助程序、同版本内嵌 BPF 的安装工具、应用入口、图标和安装脚本。
- `make windows-desktop` 通过[打包脚本](packaging/windows/package.sh)在临时目录中使用固定版本的 MyGo 工具，嵌入应用图标、版本和 DPI 清单。工作流没有配置 Authenticode 签名。
- 在 macOS 上，`make darwin` 构建并签名两个架构的 CLI，`make macos-menu` 构建本机架构的应用，`make macos-packages` 分别打包 arm64 和 amd64。[打包脚本](packaging/macos/package.sh)默认使用临时签名，文件名带 `-adhoc`。只配置 `MACOS_SIGN_IDENTITY` 时文件名带 `-unnotarized`。同时提供 Developer ID Application 身份和 `MACOS_NOTARY_PROFILE` 会为每个 CLI 和应用分别提交公证申请，均须通过。仅应用包需要装订和验证票据。CLI 文件名保持不变。在其他系统上交叉编译会跳过 Mac 签名。
- [自建 Runner 上的 macOS 发布任务](packaging/macos/release.sh)需要完整配置下列六个机密变量才会申请公证。全部留空时，两份压缩包都带 `-adhoc`，发行说明也会标明未公证。只配置部分变量、签名失败或公证失败都会阻止发布。

| GitHub 机密变量 | 用途 |
| --- | --- |
| `MACOS_CERTIFICATE_P12_BASE64`、`MACOS_CERTIFICATE_PASSWORD`、`MACOS_SIGN_IDENTITY` | 将 Developer ID Application 证书与私钥导入临时钥匙串，并选择签名身份。 |
| `MACOS_APPLE_ID`、`MACOS_APP_PASSWORD`、`MACOS_TEAM_ID` | 使用 Apple 账号、App 专用密码和团队 ID 连接公证服务。 |

在本地复核时，将最终的 14 个文件单独放在 `dist/`。临时签名包运行 `make finalize-release MACOS_ZIP_SUFFIX=-adhoc`，公证包运行 `make finalize-release MACOS_ZIP_SUFFIX=`，再运行 `make verify-checksums`。这些命令只处理已完成的文件，不会重新构建。`make release` 产生的中间校验清单不含 Mac 应用。
