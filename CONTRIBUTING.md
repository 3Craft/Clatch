# Contributing to Clatch

[简体中文](#zh-cn) · [Open an issue](https://github.com/3Craft/Clatch/issues/new/choose) · [PR template](./.github/PULL_REQUEST_TEMPLATE.md)

## Report a problem

Search [existing issues](https://github.com/3Craft/Clatch/issues) first. For a bug, include the Clatch version, OS, device role, proxy mode and the shortest set of steps that reproduces it. Say what you expected and what happened. For example:

> Windows 11 x64, desktop app, local SOCKS proxy. I entered `192.0.2.10/32` and clicked Add once. I expected the address to appear once in the draft. It appeared twice.

Use sample addresses in place of real ones. Remove credentials, subscription URLs and identifying details from screenshots and log excerpts. Keep full configurations private.

## Send a change

1. Fork [3Craft/Clatch](https://github.com/3Craft/Clatch) and branch from its latest `main`. Keep each PR focused on one problem.
2. For docs, follow the changed links and check both languages. For code, run the relevant checks below. If a change affects filtering, explain which traffic stays blocked when the proxy stops.
3. Push your branch and open a PR against `3Craft/Clatch:main`. Link the issue if there is one. Report what you ran, what you observed and what still needs a live test.

## Check your work

Run Make targets from the repository root in a Unix shell. See [build prerequisites](./docs/guide.md#build) and the [desktop guide](./apps/desktop/README.md).

| What changed? | How to check |
| --- | --- |
| CLI or gateway (Go 1.26+) | `make verify` runs formatting checks, vet, race tests, cross-builds, shell checks and CLI smoke tests. |
| Files under `bpf/` | Rebuild with `make bpf` or `make bpf-container`, then run `make verify`. |
| Desktop (Go 1.27.3+) | Run `make desktop-verify`. For UI changes, compare both languages with `make desktop-preview` on Windows or macOS. |

Offline checks do not prove that the OS enforces rules. Test live changes on an isolated machine with local console access. Note the platform and separate live results from previews.

<a id="zh-cn"></a>

## 参与 Clatch 开发

[提交 Issue](https://github.com/3Craft/Clatch/issues/new/choose) · [PR 模板](./.github/PULL_REQUEST_TEMPLATE.md)

### 反馈问题

先搜一搜[已有 Issue](https://github.com/3Craft/Clatch/issues)。报告故障时，请写明 Clatch 版本、操作系统、设备用途和代理模式，再用最少的步骤说明预期与实际结果。例如：

> Windows 11 x64，桌面客户端，本机 SOCKS 代理。我输入 `192.0.2.10/32`，只点了一次「添加」，原本只应出现一次的地址在草稿里出现了两次。

用示例地址替换真实地址。日志只截取相关几行，截图也要遮住凭据、订阅链接和个人信息。请勿公开完整配置。

### 提交改动

1. Fork [3Craft/Clatch](https://github.com/3Craft/Clatch)，从原仓最新的 `main` 创建分支。每个 PR 聚焦一个问题。
2. 修改文档后，点开相关链接并核对中英文内容。修改代码后，按下表验证。涉及防护规则时，请说明代理掉线后哪些流量仍会被拦截。
3. 推送分支，向 `3Craft/Clatch:main` 提交 PR。如有相关 Issue，请附上链接。写明实际执行的检查、观察到的结果，以及哪些行为还需要真机验证。

### 本地验证

在仓库根目录使用 Unix shell 运行 Make 命令。环境要求见[源码构建指南](./docs/guide.zh_CN.md#build)和[桌面端指南](./apps/desktop/README.md#zh-cn)。

| 改动范围 | 如何验证 |
| --- | --- |
| 命令行或网关（Go 1.26+） | `make verify` 会检查格式、运行 vet 和竞态测试、交叉编译、检查脚本语法并验证命令行输出。 |
| `bpf/` 下的文件 | 先用 `make bpf` 或 `make bpf-container` 重新构建，再运行 `make verify`。 |
| 桌面端（Go 1.27.3+） | 运行 `make desktop-verify`。修改界面后，在 Windows 或 macOS 上用 `make desktop-preview` 对照中英文预览图。 |

离线检查只能验证生成的规则，实际拦截效果要在有本地控制台的隔离设备上测试。请注明测试平台，分开记录预览结果和真机结果。

## Refresh the contributor list / 更新贡献者名单

[Update contributor credits](https://github.com/3Craft/Clatch/actions/workflows/update-contributors.yml) runs after pushes to `main`, weekly, or manually on `main`. When credits change, it opens or updates one PR from `automation/update-contributors` to `main` for both READMEs. The count excludes the workflow's own PRs so merging an update does not trigger another one.

[Update contributor credits](https://github.com/3Craft/Clatch/actions/workflows/update-contributors.yml) 会在每次推送到 `main` 后和每周定时运行，也可在 `main` 上手动运行。名单有变化时，工作流会从 `automation/update-contributors` 向 `main` 创建或更新同一个 PR，同步两份 README。统计时排除该工作流自己的 PR，避免合并后反复开新 PR。

The organization must permit **Allow GitHub Actions to create and approve pull requests** before maintainers can enable it in [repository settings](https://github.com/3Craft/Clatch/settings/actions). The workflow only submits changes. If GitHub prompts you, select **Approve workflows to run** on the PR and wait for the required checks before merging.

组织策略允许后，维护者才能在[仓库设置](https://github.com/3Craft/Clatch/settings/actions)中开启 GitHub Actions 创建和批准 PR 的权限。工作流只提交改动。若 GitHub 提示需要批准运行，请在 PR 页面点击 **Approve workflows to run**，等待必需检查通过后再合并。

To reproduce the calculation locally, use the GitHub CLI in a Unix shell to count merged PRs by author, highest count first, breaking ties by username (case-insensitive).

在 Unix shell 中用 GitHub CLI 按作者统计已合并的 PR。数量从多到少排列，数量相同时按用户名排序，忽略大小写。

```sh
gh api --paginate 'repos/3Craft/Clatch/pulls?state=closed&per_page=100' \
  --jq '.[] | select(.merged_at and .user.login) |
    select(.user.login != "github-actions[bot]" or .head.ref != "automation/update-contributors" or .head.repo.full_name != "3Craft/Clatch") |
    [.user.login, .user.avatar_url] | @tsv' |
  sort | uniq -c | sort -k1,1nr -k2,2f
```

Update the date, totals, profile links and avatar text in [English](./README.md#contributing) and [简体中文](./README.zh_CN.md#contributing) together. 请同步更新两份 README 的日期、总数、个人主页链接和头像提示。
