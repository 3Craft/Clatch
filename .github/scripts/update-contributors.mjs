import fs from 'node:fs/promises'

const repository = process.env.GITHUB_REPOSITORY || '3Craft/Clatch'
const apiBase = process.env.GITHUB_API_URL || 'https://api.github.com'
const token = process.env.GITHUB_TOKEN
const headers = {
  Accept: 'application/vnd.github+json',
  'User-Agent': 'Clatch-contributor-updater',
  ...(token ? { Authorization: `Bearer ${token}` } : {}),
}

function countsTowardCredits(pull) {
  if (!pull.merged_at || !pull.user?.login) return false
  // A maintainer opens the credits PR. Counting it would always require another update.
  return !(
    pull.head?.repo?.full_name === repository &&
    pull.head.ref === 'automation/update-contributors' &&
    pull.base?.ref === 'main'
  )
}

async function getMergedPulls() {
  const pulls = []
  for (let page = 1; ; page += 1) {
    const response = await fetch(
      `${apiBase}/repos/${repository}/pulls?state=closed&per_page=100&page=${page}`,
      { headers },
    )
    if (!response.ok) {
      throw new Error(`GitHub API ${response.status}: ${await response.text()}`)
    }
    const pagePulls = await response.json()
    pulls.push(...pagePulls.filter(countsTowardCredits))
    if (pagePulls.length < 100) return pulls
  }
}

function contributorStats(pulls) {
  const byLogin = new Map()
  for (const pull of pulls) {
    const login = pull.user.login
    const previous = byLogin.get(login) || {
      login,
      count: 0,
      avatar: pull.user.avatar_url,
    }
    previous.count += 1
    previous.avatar ||= pull.user.avatar_url
    byLogin.set(login, previous)
  }
  return [...byLogin.values()].sort(
    (a, b) =>
      b.count -
        a.count ||
      a.login.localeCompare(b.login, undefined, { sensitivity: 'base' }),
  )
}

function englishBlock(stats, date) {
  const total = stats.reduce((sum, contributor) => sum + contributor.count, 0)
  const people = stats.length
  const avatars = stats
    .map(
      ({ login, count, avatar }) =>
        `  <a href="https://github.com/${login}"><img src="${avatar}" width="56" height="56" alt="${login}, ${count} merged PR${count === 1 ? '' : 's'}" title="${login} · ${count} merged PR${count === 1 ? '' : 's'}"></a>`,
    )
    .join('\n')
  return `As of **${date}**, **${people} author${people === 1 ? '' : 's'}** contributed **${total} [merged PR${total === 1 ? '' : 's'}](https://github.com/${repository}/pulls?q=is%3Apr+is%3Amerged)**. Hover over a photo for the count or select it to visit the author's GitHub profile.

<p>
${avatars}
</p>`
}

function chineseBlock(stats, date) {
  const total = stats.reduce((sum, contributor) => sum + contributor.count, 0)
  const people = stats.length
  const avatars = stats
    .map(
      ({ login, count, avatar }) =>
        `  <a href="https://github.com/${login}"><img src="${avatar}" width="56" height="56" alt="${login}，${count} 个已合并 PR" title="${login} · ${count} 个已合并 PR"></a>`,
    )
    .join('\n')
  return `截至 **${date}**，Clatch 已合并 **${people} 位贡献者**提交的 **[${total} 个 PR](https://github.com/${repository}/pulls?q=is%3Apr+is%3Amerged)**。鼠标悬停在头像上可查看合并数量，点击头像可访问作者的 GitHub 主页。

<p>
${avatars}
</p>`
}

function replaceBlock(markdown, block, language) {
  const marker = /<!-- contributors:start -->[\s\S]*?<!-- contributors:end -->/
  const current = markdown.match(marker)?.[0]
  if (!current) throw new Error(`Contributor markers are missing from ${language} README`)
  const generated = `<!-- contributors:start -->\n${block}\n<!-- contributors:end -->`
  const normalize = (value) =>
    value
      .replace(/\d{4}-\d{2}-\d{2}/g, 'SNAPSHOT_DATE')
      .replace(/\d{4} 年 \d{1,2} 月 \d{1,2} 日/g, 'SNAPSHOT_DATE')
  return normalize(current) === normalize(generated)
    ? markdown
    : markdown.replace(marker, generated)
}

const pulls = await getMergedPulls()
const stats = contributorStats(pulls)
// Keep a pending snapshot stable across scheduled runs on different days.
const latest = new Date(pulls.map((pull) => pull.merged_at).sort().at(-1) ?? Date.now())
const date = latest.toISOString().slice(0, 10)
const chineseDate = `${latest.getUTCFullYear()} 年 ${latest.getUTCMonth() + 1} 月 ${latest.getUTCDate()} 日`
const english = await fs.readFile('README.md', 'utf8')
const chinese = await fs.readFile('README.zh_CN.md', 'utf8')
await fs.writeFile('README.md', replaceBlock(english, englishBlock(stats, date), 'English'), 'utf8')
await fs.writeFile('README.zh_CN.md', replaceBlock(chinese, chineseBlock(stats, chineseDate), '简体中文'), 'utf8')
console.log(`Contributor snapshot: ${stats.length} authors, ${stats.reduce((sum, item) => sum + item.count, 0)} merged PRs`)
