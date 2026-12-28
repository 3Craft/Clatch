// Streamlined desktop GUI interactive prototype.
// Local memory only: no CLI calls, network requests, or persistence.
'use strict';

const paths = {
  shield: 'M12 2 3.5 5.3v6.2C3.5 16.7 7 20 12 22c5-2 8.5-5.3 8.5-10.5V5.3Z M8.5 11.8l2.4 2.4 4.8-5',
  list: 'M9 5h12M9 12h12M9 19h12M3 5l1 1 2-2M3 12l1 1 2-2M3 19l1 1 2-2',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.08a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z',
  laptop: 'M4 16V5q0-1 1-1h14q1 0 1 1v11M2 17h20l-1 2q-.5 1-2 1H5q-1.5 0-2-1Z',
  router: 'M4 11h16q2 0 2 2v5q0 2-2 2H4q-2 0-2-2v-5q0-2 2-2ZM5 11V4m14 7V4M6 15.5h.1m4 0h.1m4 0h4',
  down: 'm6 9 6 6 6-6',
  right: 'm9 5 7 7-7 7',
  back: 'm15 5-7 7 7 7',
  pause: 'M8 5v14M16 5v14',
  play: 'M6 4.5v15L19 12Z',
  refresh: 'M20 4v6h-6M4 20v-6h6M4.8 8a8.25 8.25 0 0 1 14.7 1M19.2 16a8.25 8.25 0 0 1-14.7-1',
  globe: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c5.5 5 5.5 15 0 20-5.5-5-5.5-15 0-20Z',
  direct: 'M4 18 18 4M7 4h11v11M4 10v8q0 2 2 2h8',
  dns: 'M5 4h14q2 0 2 2v2q0 2-2 2H5q-2 0-2-2V6q0-2 2-2ZM5 14h14q2 0 2 2v2q0 2-2 2H5q-2 0-2-2v-2q0-2 2-2ZM7 7h.2M7 17h.2M11 7h5m-5 10h5',
  block: 'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0M5.3 5.3l13.4 13.4',
  close: 'M6 6l12 12M18 6 6 18',
  plus: 'M5 12h14M12 5v14',
  trash: 'M3 6h18M9 6V3h6v3M5 6l1 14q0 1 1 1h10q1 0 1-1l1-14M10 10v7m4-7v7',
  search: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0M16 16l5 5',
  check: 'M4 12l5 5L20 6',
  info: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v6m0-10v.2',
  alert: 'M12 3 1.5 21h21ZM12 10v4m0 3v.2',
  radar: 'M12 12a2 2 0 1 0 0-.01M16.24 7.76a6 6 0 1 0 0 8.48M19.07 4.93a10 10 0 1 0 0 14.14',
};

const icon = (key, n = 17) => `<svg class="icon" width="${n}" height="${n}" aria-hidden="true"
  viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${key === 'pause' ? 3 : 1.8}"
  stroke-linecap="round" stroke-linejoin="round"><path d="${paths[key]}"/></svg>`;
const box = (key, color = '', n = 20) => `<span class="box-icon ${color}">${icon(key, n)}</span>`;
const button = (action, label, glyph = '', style = '', disabled = false) =>
  `<button type="button" class="btn ${style}" data-do="${action}" ${disabled ? 'disabled' : ''}>${glyph ? icon(glyph) : ''}${label}</button>`;
const link = (action, label, arrow = 'right') =>
  `<button type="button" class="link" data-do="${action}">${label}${arrow ? icon(arrow, 14) : ''}</button>`;
const tool = (action, label, glyph, style = '') =>
  `<button type="button" class="tool ${style}" aria-label="${label}" title="${label}" data-do="${action}">${icon(glyph, 19)}</button>`;
const notice = (message, color = '') =>
  `<div class="notice ${color}">${icon(color ? 'alert' : 'info')}<span>${message}</span></div>`;
const rows = pairs => `<dl>${pairs.map(([k, v]) => `<div class="row"><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const value = (glyph, title, caption, end, color = '') =>
  `<div class="value">${box(glyph, color, 18)}<div><b>${title}</b><small>${caption}</small></div>${end}</div>`;
const section = (title, right = '') => `<div class="heading"><h2>${title}</h2><div class="heading-tools">${right}</div></div>`;
const $ = selector => document.querySelector(selector);
const main = $('main');
const dialog = $('dialog');
const time = millis => new Date(millis).toTimeString().slice(0, 8);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const platforms = {
  mac: { name: 'macOS', scope: '本机', engine: 'PF', iface: 'utun5' },
  win: { name: 'Windows', scope: '本机所有网卡', engine: 'WFP', iface: '本机 HTTP / SOCKS 代理' },
  linux: { name: 'Linux 网关', scope: '网关及接入设备', engine: 'TCX + nftables', iface: 'enp1s0' },
};

const checks = [
  ['代理访问', 'globe', '', '通过代理测试 HTTPS 访问'],
  ['直连访问', 'direct', 'sky', '测试白名单直连地址'],
  ['域名解析', 'dns', 'lilac', '检查 DNS 解析是否正常'],
];

// Only 2 primary tabs in the top nav. Settings sits on the right gear icon.
const tabs = {
  home: ['防护', 'shield'],
  list: ['直连名单', 'list'],
};

const sampleBlocks = [
  ['203.0.113.86', 'TCP', 443, 'curl', 12],
  ['192.0.2.128', 'UDP', 443, 'Chrome', 68],
  ['198.51.100.24', 'TCP', 80, 'Slack', 125],
  ['203.0.113.81', 'TCP', 443, 'Safari', 160],
  ['192.0.2.48', 'UDP', 53, 'mDNSResponder', 177],
];

// Simulated local Clash / Mihomo nodes and DNS answers for the macOS unified lookup.
const detectedNodes = [
  { host: 'jp-edge.example.org', ips: ['198.51.100.10'] },
  { host: 'us-west.example.org', ips: ['203.0.113.42', '203.0.113.43'] },
  { host: 'sg-direct.example.org', ips: ['198.51.100.88'] },
];

function example(platform, scenario) {
  const fresh = scenario === 'new';
  const entries = ['198.51.100.10/32', '192.0.2.0/28'];
  if (platform === 'win') entries.push('192.168.50.1/32');
  const now = Date.now();
  return {
    platform,
    scenario,
    page: 'home',
    entries: fresh ? [] : entries,
    savedEntries: fresh ? [] : [...entries],
    geo: fresh ? null : ['192.0.2.224/28', '203.0.113.192/27'],
    geoUpdate: platform === 'mac' && !fresh,
    followed: platform === 'mac' && !fresh ? { 'jp-edge.example.org': ['198.51.100.10'] } : {},
    state: scenario === 'offline' ? 'verified' : scenario,
    offline: scenario === 'offline',
    checked: now,
    probed: now,
    observed: now,
    events: fresh ? [] : sampleBlocks,
    deadline: scenario === 'hold' ? now + 15 * 60000 : scenario === 'trial' ? now + 10 * 60000 : 0,
    checking: false,
    // Page-local state: never leaks across pages!
    lookupInput: '',
    lookupError: '',
    lookupResult: null,
    listFilter: '',
    listBulk: false,
    // Settings state
    themeMode: 'system', // system | light | dark
    language: 'zh',
    hideDock: false,
    showTray: true,
    launchAtLogin: true,
    notifyAnomaly: true,
    watchEnabled: platform === 'mac' && !fresh,
    fastReconnect: platform === 'mac' && !fresh,
    admin: platform !== 'win',
    appVersion: 'v0.14.2',
    componentUpdate: scenario === 'compUpdate',
    updateState: 'idle', // idle | checking | latest | available
  };
}

let demo = example('mac', 'verified');
let toastTimer;

const pf = () => platforms[demo.platform];
const isMac = () => demo.platform === 'mac';
const isWin = () => demo.platform === 'win';
const isLinux = () => demo.platform === 'linux';
const isLive = () => demo.state === 'verified';
const isLocked = () => !isLive() && demo.state !== 'trial';
const deviceIcon = () => isLinux() ? 'router' : 'laptop';
const winDirty = () => isWin() && JSON.stringify(demo.entries) !== JSON.stringify(demo.savedEntries);

function toast(text) {
  clearTimeout(toastTimer);
  $('#toast').textContent = text;
  if (text) toastTimer = setTimeout(() => { $('#toast').textContent = ''; }, 3000);
}

function applyTheme() {
  const sysDark = matchMedia('(prefers-color-scheme: dark)').matches;
  const dark = demo.themeMode === 'dark' || (demo.themeMode === 'system' && sysDark);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}

function navigate(page) {
  toast('');
  dialog.close();
  // Leaving the page clears transient inline input errors so nothing bleeds across views.
  if (page !== demo.page) {
    demo.lookupError = '';
  }
  demo.page = page;
  render();
  main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function render() {
  applyTheme();
  const titleMap = { home: '防护', list: '直连名单', settings: '设置', logs: '拦截日志' };
  document.title = `Clatch · ${titleMap[demo.page] || '防护'}（极简原型）`;
  const activeTab = demo.page === 'logs' ? 'home' : demo.page;
  $('nav').innerHTML = Object.entries(tabs).map(([id, [label, glyph]]) =>
    `<button type="button" data-do="go:${id}" ${id === activeTab ? 'aria-current="page"' : ''}>${icon(glyph, 18)}${label}</button>`
  ).join('');
  $('#tools').innerHTML =
    `<button type="button" class="chip" data-do="demo" aria-haspopup="dialog">${icon(deviceIcon(), 15)}${pf().name} 演示${icon('down', 13)}</button>` +
    tool('go:settings', '设置', 'settings', demo.page === 'settings' ? 'active' : '');
  main.innerHTML = {
    home: homePage,
    list: listPage,
    settings: settingsPage,
    logs: logsPage,
  }[demo.page]();
  updateCountdown();
}

function modal(title, html, submit, onSubmit, options = {}) {
  toast('');
  dialog.innerHTML = `<div class="modal-header"><h2 id="heading">${title}</h2>${tool('close', '关闭', 'close')}</div>
    <form>${html}<div role="alert" class="error"></div>
      <div class="actions">
        ${submit ? button(options.back || 'close', options.back ? '上一步' : '取消') : ''}
        <button type="submit" class="btn ${options.danger ? 'danger' : options.warn ? 'caution' : 'primary'}">${submit || '完成'}</button>
      </div>
    </form>`;
  dialog.querySelector('form').onsubmit = event => {
    event.preventDefault();
    if (onSubmit) onSubmit(new FormData(event.target));
    else dialog.close();
  };
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  const first = dialog.querySelector('input:not([type=checkbox]),select') || dialog.querySelector('.tool');
  if (first) first.focus();
}
const modalError = msg => { const el = $('dialog .error'); if (el) el.textContent = msg; };

function selectDemo() {
  const scenes = {
    verified: '正常防护',
    offline: '代理访问失败',
    detached: 'PF 规则脱落（macOS）',
    hold: '防护已暂停',
    trial: '试用待确认',
    new: '首次启用',
    uncertain: '没有核验权限',
    compUpdate: '有组件更新（macOS）',
  };
  const opts = (map, sel) => Object.entries(map).map(([k, v]) => `<option value="${k}" ${k === sel ? 'selected' : ''}>${v}</option>`).join('');
  modal('切换演示情境', `<p>纯前端交互原型，不会修改你的设备。切换会重置本次演示状态。</p>
    <label>运行平台<select name="platform">${opts(Object.fromEntries(Object.entries(platforms).map(([k, v]) => [k, v.name])), demo.platform)}</select></label>
    <label>情境状态<select name="scene">${opts(scenes, demo.scenario)}</select></label>`,
    '应用情境', data => {
      const p = data.get('platform');
      const s = data.get('scene');
      const prevTheme = demo.themeMode;
      demo = example(p, s);
      if (s === 'compUpdate') demo.state = 'verified';
      demo.themeMode = prevTheme;
      navigate('home');
    });
  const sync = () => {
    const p = $('select[name=platform]').value;
    const sc = $('select[name=scene]');
    sc.querySelector('[value=detached]').disabled = p !== 'mac';
    sc.querySelector('[value=compUpdate]').disabled = p !== 'mac';
    sc.querySelector('[value=offline]').disabled = p === 'win';
    sc.querySelector('[value=trial]').disabled = p === 'win';
    if (sc.selectedOptions[0]?.disabled) sc.value = 'verified';
  };
  $('select[name=platform]').onchange = sync;
  sync();
}

// =========================================================================
// PAGE 1: 防护 (Home: Status + Connectivity + Unified Lookup + Summary)
// =========================================================================

function hero() {
  const countdown = '<b data-clock></b>';
  const primary = (act, label, glyph) => button(act, label, glyph, 'primary');
  const map = {
    verified: [
      '防护已生效',
      isLinux() ? '经此网关上网的设备只能直连获准的公网地址。' : '即使代理断开，也会拦截名单外的公网直连。',
      recheckButton() +
        (isWin() ? button('go:list', '管理名单', 'list') : button('pause', '暂停防护', 'pause')) +
        link('details', '规则详情'),
    ],
    hold: [
      '防护已暂停',
      `名单外的请求可能直接联网。预计 ${countdown} 后恢复。`,
      primary('resume', '立即恢复', 'play') + link('details', '暂停详情'),
    ],
    detached: [
      '防护未生效',
      'macOS 当前未加载已保存的 Clatch 规则，应用可能绕过代理直连。',
      primary('repairPF', '恢复防护…', 'shield') + button('recheck', '重新核验', 'refresh'),
    ],
    uncertain: [
      '无法确认防护状态',
      '读取系统规则需要管理员权限，请授权后重新核验。',
      primary('authorize', '授权并核验', 'shield') + link('details', '查看原因'),
    ],
    new: [
      '防止意外直连',
      `为${pf().scope}启用白名单防漏保护。只需准备好代理服务器地址。`,
      primary('setup', '开始启用', 'shield'),
    ],
    trial: [
      '试用防护中',
      `新规则已临时生效，${countdown} 后未确认将自动回滚。`,
      primary('keep', '保留防护', 'check') + button('rollback', '立即回滚') + link('details', '规则详情'),
    ],
  };
  const [title, desc, acts] = map[demo.state];
  return `<section class="hero ${demo.state}">${$('#emblem').innerHTML}
    <div class="lead"><h1>${title}</h1><p>${desc}</p><div class="actions">${acts}</div></div>
  </section>`;
}

function recheckButton() {
  const label = isWin() ? '核验规则' : '检查连接';
  return demo.checking
    ? `<button type="button" class="btn primary" disabled>${icon('refresh')}检查中…</button>`
    : button('recheck', label, 'refresh', 'primary');
}

function checkStatus(i) {
  if (isLocked() || demo.checking) return `<span class="status wait">${demo.checking ? '检查中' : '未检查'}</span>`;
  if (i === 0 && demo.offline) return '<span class="status problem">失败</span>';
  return '<span class="status">正常</span>';
}

function checkStrip() {
  const items = isWin()
    ? [['所有网卡', 'laptop', '', '已保护'], ['本机回环', 'router', 'sky', '允许'], ['公网 IPv6', 'shield', 'lilac', '阻断']]
    : checks;
  return `<section class="checks" aria-label="${isWin() ? '防护范围' : '连接检查'}">
    ${items.map(([name, glyph, color, res], i) => `
      <button type="button" class="check" data-do="${isWin() ? 'details' : 'network'}">
        ${box(glyph, color)}<b>${name}</b>
        ${isWin() ? `<span class="status">${res}</span>` : checkStatus(i)}
        ${icon('right', 14)}
      </button>`).join('')}
  </section>`;
}

function lookupSection() {
  const placeholder = isMac()
    ? '输入 IPv4 地址或域名（如 203.0.113.8 或 us-west.example.org）'
    : '输入单个 IPv4 地址（如 203.0.113.8）';
  const verdictHtml = demo.lookupResult ? renderVerdict(demo.lookupResult) : '';
  return `<section class="card">
    <div class="heading">
      <div>
        <h2>这个地址能直连吗？</h2>
        <small>${isMac() ? '输入任意 IPv4 或域名查询放行状态；被拦可直接放行或持续同步。' : '查询单个 IPv4 是否在当前直连白名单内。'}</small>
      </div>
    </div>
    <form class="inputrow" id="lookup-form">
      <label class="search">${icon('search')}<input type="text" name="target" id="lookup-input" value="${esc(demo.lookupInput)}" placeholder="${placeholder}" autocomplete="off" aria-label="查询地址"></label>
      <button type="submit" class="btn primary">查询</button>
    </form>
    <div id="lookup-error" class="error" role="alert">${esc(demo.lookupError)}</div>
    ${verdictHtml}
  </section>`;
}

function renderVerdict(r) {
  if (r.kind === 'ip') {
    const allowed = !!r.rule;
    return `<div class="verdict ${allowed ? 'allow' : 'block'}">
      <div class="verdict-head">
        <div class="verdict-meta">
          <b>${allowed ? '允许直连' : '阻止直连'}</b>
          <span class="mono">${esc(r.ip)}</span>
          <span class="pill ${allowed ? 'ok' : 'bad'}">${allowed ? `命中 ${esc(r.rule)}` : '不在白名单'}</span>
        </div>
        ${!allowed && isLive() ? button(`quickAllow:${r.ip}`, '放行此 IP…', 'plus', 'sm') : ''}
      </div>
      <small>${allowed ? (isWin() ? '依据当前草稿规则判断。' : '系统规则已允许此地址直连。') : '代理断开或未接管时，直连该地址会被 Clatch 拦截。'}</small>
    </div>`;
  }
  // Domain / proxy node verdict (macOS)
  const allAllowed = r.ips.every(item => !!item.rule);
  const followed = !!demo.followed[r.host];
  const followRow = followed
    ? `<div class="verdict-ip">
        <small>已由后台守护自动同步域名 IPv4 变化</small>
        ${button(`unfollow:${r.host}`, '停止同步…', '', 'sm')}
      </div>`
    : `<div class="verdict-ip">
        <small>${demo.watchEnabled ? '代理节点 IP 可能变动，可由后台守护自动同步此域名。' : '开启「设置 → 后台守护」后，可自动同步此域名的 IPv4 变化。'}</small>
        ${demo.watchEnabled
          ? button(`follow:${r.host}`, '持续同步域名…', '', 'sm')
          : button('go:settings', '去开启守护', '', 'sm')}
      </div>`;
  return `<div class="verdict ${allAllowed ? 'allow' : 'block'}">
    <div class="verdict-head">
      <div class="verdict-meta">
        <b>${allAllowed ? '节点地址已获放行' : '部分节点地址被拦截'}</b>
        <span class="mono">${esc(r.host)}</span>
      </div>
      <small>规则放行不代表远端一定可达</small>
    </div>
    ${r.ips.map(item => `<div class="verdict-ip">
      <div class="verdict-meta">
        <span class="mono">${esc(item.ip)}</span>
        <span class="pill ${item.rule ? 'ok' : 'bad'}">${item.rule ? `已放行 · ${esc(item.rule)}` : '被 PF 拦截'}</span>
      </div>
      ${!item.rule && isLive() ? button(`quickAllow:${item.ip}`, '放行 IP…', 'plus', 'sm') : ''}
    </div>`).join('')}
    ${followRow}
  </div>`;
}

function summarySection() {
  const extraLink = isLinux()
    ? link('details', '规则详情')
    : `${button('verifyRules', '核验规则', 'refresh', 'sm')}${button('go:logs', '拦截日志…', '', 'sm')}`;
  const blockText = demo.events.length
    ? `${time(demo.observed - demo.events[0][4] * 1000)} · ${demo.events[0][3]} → ${demo.events[0][0]}:${demo.events[0][2]}`
    : '本次尚未记录到拦截';
  const followedCount = Object.keys(demo.followed).length;
  const listDesc = `${demo.entries.length} 条自定义` +
    (demo.geo ? ` · GeoIP CN (${demo.geo.length})` : '') +
    (followedCount ? ` · ${followedCount} 个同步域名` : '');
  const listRows = isLinux()
    ? [
        value('router', '网关与接口', `${pf().scope} · ${pf().iface} · ${pf().engine}`, link('details', '查看')),
        value('list', '直连白名单', listDesc, link('go:list', '管理')),
        value('block', '累计拦截', '1,284 个数据包', ''),
      ]
    : [
        value('laptop', '防护状态', `${pf().scope} · ${pf().engine} · ${isMac() ? '代理接口 ' + pf().iface : pf().iface} · 核验于 ${time(demo.checked)}`, link('details', '详情')),
        value('list', '直连白名单', listDesc, link('go:list', '管理')),
        value('block', '最近拦截', blockText, link('go:logs', '查看日志'), 'rose'),
      ];
  return `<section>
    ${section('运行摘要', extraLink)}
    <div class="panel">${listRows.join('')}</div>
  </section>`;
}

function onboardingPanel() {
  const tips = {
    new: [
      ['router', '沿用现有代理', isWin() ? '使用本机 HTTP / SOCKS 代理，保护本机全部网卡。' : '连接现有代理，准备好代理服务器的远端 IPv4。'],
      ['list', '先预览再试用', isWin() ? '确认完整白名单后立即生效（Windows 无自动回滚）。' : '开启 10 分钟试用，测试常用应用后再确认保留，未确认会自动回滚。'],
    ],
    hold: [
      ['pause', '暂停期间不拦截直连', `${pf().scope} 的应用可直接联网。随时可点击上方「立即恢复」。`],
      ['shield', '到期自动恢复', '倒计时结束或重启设备后将自动恢复防护规则。'],
    ],
    detached: [
      ['alert', '为什么规则会脱落？', '系统更新、重启或其它防火墙工具可能重置了 macOS 主 PF 规则集。点击「恢复防护…」可按已保存配置重新加载。'],
      ['shield', '建议开启后台守护', '在「设置 → 后台守护」启用后，Clatch 会每 3 秒自动巡检并修复脱落的规则。'],
    ],
    uncertain: [
      ['info', '需要读取权限', '在未获得规则核验结果前，Clatch 不会显示绿色「已生效」，也暂不允许修改名单。'],
    ],
  }[demo.state];
  return `<section>
    ${section(demo.state === 'new' ? '启用前只需知道两件事' : '当前状态说明')}
    <div class="panel">${tips.map(([g, t, d]) => value(g, t, d, '')).join('')}</div>
  </section>`;
}

function homePage() {
  const compBanner = isMac() && demo.componentUpdate ? `
    <div class="banner-bar">
      <span><b>本机组件有可用更新</b> · CLI 与 Clatch Sentinel 可升级至 ${demo.appVersion}</span>
      ${button('upgradeComponents', '立即升级…', '', 'primary sm')}
    </div>` : '';
  const offlineNotice = demo.offline
    ? notice('代理访问测试失败，但直连防护仍然生效。可在下方排查代理节点地址是否已被放行。', 'amber')
    : '';
  const body = isLocked()
    ? onboardingPanel()
    : `${compBanner}${offlineNotice}${checkStrip()}${lookupSection()}${summarySection()}`;
  return `${hero()}<div class="home">${body}</div>`;
}

// =========================================================================
// PAGE 2: 直连名单 (All direct allow sources in one place)
// =========================================================================

function listPage() {
  const headerAction = isLive()
    ? `${isMac() ? button('importNodes', '从本机配置读取…', 'radar') : ''}${isWin() ? button('toggleBulk', demo.listBulk ? '返回列表' : '批量编辑') : ''}${button('add', '添加地址', 'plus', 'primary')}`
    : link('go:home', '返回防护');
  const readOnly = isLive() ? '' : notice('当前仅可查看名单。请先返回「防护」恢复或完成核验。', 'amber');
  const dirtyBar = winDirty() ? `
    <div class="banner-bar warn section">
      <span>白名单草稿有未应用的更改</span>
      ${button('applyWin', '应用更改…', 'check', 'primary sm')}
    </div>` : '';
  const geoBar = demo.geo ? `
    <div class="banner-bar">
      <span><b>GeoIP CN</b> · ${demo.geo.length} 个示例网段（只读分组）</span>
      <div class="actions">
        ${isWin() ? button('removeGeo', '移除…', '', 'sm') : ''}
        ${demo.geoUpdate ? button('updateGeo', '更新…', '', 'sm') : '<span class="pill ok">已是最新</span>'}
      </div>
    </div>` : '';

  const followedKeys = Object.keys(demo.followed);
  const followedSection = isMac() && followedKeys.length ? `
    <div class="section">
      ${section('自动同步的节点域名', '<small>由后台守护按 DNS 解析更新</small>')}
      <div class="panel">
        ${followedKeys.map(host => value('radar', host, `当前解析 → ${demo.followed[host].join(', ')}`,
          isLive() ? button(`unfollow:${host}`, '停止同步…', '', 'sm') : '')).join('')}
      </div>
    </div>` : '';

  const body = demo.listBulk
    ? `<div class="section">
        <small>每行一个 IPv4 地址或 CIDR 网段：</small>
        <textarea id="bulk-text">${esc(demo.entries.join('\n'))}</textarea>
        <div class="actions section">${button('saveBulk', '保存到草稿', 'check', 'primary')}${button('toggleBulk', '取消')}</div>
      </div>`
    : `<div class="inputrow">
        <label class="search">${icon('search')}<input type="search" id="list-find" value="${esc(demo.listFilter)}" placeholder="搜索地址或网段" aria-label="搜索名单"></label>
      </div>
      <div class="panel section" id="list-results">${renderEntries(demo.listFilter)}</div>`;

  return `<div class="content">
    <div class="heading">
      <div>
        <h1>直连名单</h1>
        <p>名单内的地址可被所有应用直连，仅添加你信任的地址。</p>
      </div>
      <div class="heading-tools">${headerAction}</div>
    </div>
    ${readOnly}
    ${geoBar}
    ${body}
    ${dirtyBar}
    ${followedSection}
    <p class="small section">${isWin()
      ? '本机回环始终允许；修改后需点「应用更改…」确认生效。'
      : '管理员授权后立即生效。回环与局域网规则独立于自定义名单。'}</p>
  </div>`;
}

function renderEntries(filter) {
  const q = filter.trim();
  const items = demo.entries.filter(c => !q || c.includes(q));
  if (!items.length) return `<p class="empty">${q ? '没有匹配条目' : '暂无自定义条目'}</p>`;
  return items.map(cidr => value(
    cidr.endsWith('/32') ? 'direct' : 'router',
    shortIP(cidr),
    spanLabel(cidr),
    link(`inspectEntry:${shortIP(cidr)}`, '检查', '') +
      (isLive() ? tool(`remove:${cidr}`, `移除 ${shortIP(cidr)}`, 'trash', 'destructive') : '')
  )).join('');
}

// =========================================================================
// PAGE 3: 设置 (Clean, single-responsibility preferences & system policies)
// =========================================================================

function toggleSwitch(action, checked, label) {
  return `<button type="button" class="switch" role="switch" aria-checked="${checked}" aria-label="${label}" data-do="${action}"></button>`;
}

function settingsPage() {
  const dockLabel = isWin() ? '隐藏任务栏图标' : isLinux() ? '隐藏 Dock 图标（仅 X11）' : '隐藏 Dock 图标';
  const trayLabel = isWin() ? '在系统托盘显示图标' : isLinux() ? '在顶栏显示图标' : '在菜单栏显示图标';

  const updateBanner = demo.updateState === 'available' ? `
    <div class="banner-bar">
      <span>发现新版本 <b>v0.15.0</b>，可一键下载并重启更新</span>
      ${button('installUpdate', '更新并重启…', '', 'primary sm')}
    </div>` : demo.updateState === 'latest' ? `
    <div class="banner-bar">
      <span>已是最新版本（${demo.appVersion}）</span>
    </div>` : '';

  const policyRows = isMac() ? `
    <div class="setting-row">
      <div class="setting-text">
        <b>后台守护 <span class="pill ${demo.watchEnabled ? 'ok' : ''}">${demo.watchEnabled ? '运行中' : '未启用'}</span></b>
        <small>开机自动运行，每 3 秒巡检并修复脱落的 PF 规则、跟踪可信 TUN 接口，并同步已授权的节点域名。</small>
      </div>
      <div class="setting-control">
        ${button('toggleWatch', demo.watchEnabled ? '停用…' : '启用…', '', 'sm')}
      </div>
    </div>
    <div class="setting-row">
      <div class="setting-text">
        <b>切换网络时快速重连代理</b>
        <small>Clatch 运行期间，切网时关闭旧出口上闲置的代理 TCP 会话，帮助应用更快恢复（当前支持 Mihomo / Clash 内核）。</small>
      </div>
      <div class="setting-control">
        ${toggleSwitch('toggleReconnect', demo.fastReconnect, '切换网络时快速重连代理')}
      </div>
    </div>` : isWin() ? `
    <div class="setting-row">
      <div class="setting-text">
        <b>权限模式 <span class="pill ${demo.admin ? 'ok' : 'warn'}">${demo.admin ? '管理员' : '标准用户'}</span></b>
        <small>读取和应用 Windows WFP 规则需要管理员权限。</small>
      </div>
      <div class="setting-control">
        ${demo.admin ? '' : button('elevate', '以管理员重新打开…', '', 'sm')}
      </div>
    </div>
    <div class="setting-row">
      <div class="setting-text">
        <b>解除网络保护</b>
        <small>移除 Clatch 安装的 WFP 过滤规则，应用将恢复直接联网。</small>
      </div>
      <div class="setting-control">
        ${button('disableWin', '解除保护…', '', 'sm ghost-danger')}
      </div>
    </div>` : `
    <div class="setting-row">
      <div class="setting-text">
        <b>系统授权</b>
        <small>在 Linux 网关上读取和修改规则均需系统管理员授权，暂停防护请前往「防护」页操作。</small>
      </div>
    </div>`;

  const macComponents = isMac() ? `
    <div class="setting-row">
      <div class="setting-text">
        <b>本机组件</b>
        <small>CLI ${demo.appVersion}${demo.componentUpdate ? ' → v0.15.0' : ''} · Clatch Sentinel（哨兵） ${demo.appVersion}${demo.componentUpdate ? ' → v0.15.0' : ''}</small>
      </div>
      <div class="setting-control">
        ${demo.componentUpdate ? button('upgradeComponents', '升级组件…', '', 'primary sm') : '<span class="pill ok">已就绪</span>'}
      </div>
    </div>` : '';

  return `<div class="content">
    <div class="heading">
      <div>
        <h1>设置</h1>
        <p>Clatch 桌面端 ${demo.appVersion} · 仅保留偏好、守护策略与版本维护</p>
      </div>
      <div class="heading-tools">
        ${button('checkUpdate', demo.updateState === 'checking' ? '检查中…' : '检查更新', 'refresh', '', demo.updateState === 'checking')}
      </div>
    </div>
    ${updateBanner}

    <div class="settings-group">
      <div class="group-title">通用</div>
      <div class="panel">
        <div class="setting-row">
          <div class="setting-text"><b>外观</b></div>
          <div class="setting-control">
            <div class="seg" role="group" aria-label="外观">
              ${[['system', '跟随系统'], ['light', '浅色'], ['dark', '深色']].map(([m, label]) =>
                `<button type="button" data-do="setTheme:${m}" aria-pressed="${demo.themeMode === m}">${label}</button>`).join('')}
            </div>
          </div>
        </div>
        <div class="setting-row">
          <div class="setting-text"><b>语言</b></div>
          <div class="setting-control">
            <select id="lang-select" aria-label="语言">
              <option value="system" ${demo.language === 'system' ? 'selected' : ''}>跟随系统</option>
              <option value="zh" ${demo.language === 'zh' ? 'selected' : ''}>简体中文</option>
              <option value="en" ${demo.language === 'en' ? 'selected' : ''}>English</option>
            </select>
          </div>
        </div>
        <div class="setting-row">
          <div class="setting-text"><b>${dockLabel}</b></div>
          <div class="setting-control">${toggleSwitch('toggleOpt:hideDock', demo.hideDock, dockLabel)}</div>
        </div>
        <div class="setting-row">
          <div class="setting-text">
            <b>${trayLabel}</b>
            ${!demo.showTray ? '<small>关闭主窗口将直接退出客户端；重新打开 Clatch 可恢复窗口。</small>' : ''}
          </div>
          <div class="setting-control">${toggleSwitch('toggleOpt:showTray', demo.showTray, trayLabel)}</div>
        </div>
        <div class="setting-row">
          <div class="setting-text"><b>登录时启动 Clatch</b></div>
          <div class="setting-control">${toggleSwitch('toggleOpt:launchAtLogin', demo.launchAtLogin, '登录时启动 Clatch')}</div>
        </div>
        <div class="setting-row">
          <div class="setting-text"><b>防护出现异常时通知我</b></div>
          <div class="setting-control">${toggleSwitch('toggleOpt:notifyAnomaly', demo.notifyAnomaly, '防护出现异常时通知我')}</div>
        </div>
      </div>
    </div>

    <div class="settings-group">
      <div class="group-title">防护策略</div>
      <div class="panel">${policyRows}</div>
    </div>

    <div class="settings-group">
      <div class="group-title">应用与组件</div>
      <div class="panel">
        ${macComponents}
        <div class="setting-row">
          <div class="setting-text">
            <b>退出客户端</b>
            <small>退出桌面端后，已安装的防护规则与后台守护仍然保留。</small>
          </div>
          <div class="setting-control">
            ${button('quitApp', '退出客户端', '', 'sm')}
          </div>
        </div>
      </div>
    </div>
  </div>`;
}

// =========================================================================
// SUBVIEW: 拦截日志 (Independent window in real app)
// =========================================================================

function logsPage() {
  return `<div class="content">
    ${link('go:home', icon('back', 15) + '返回防护', '')}
    <div class="heading section">
      <div>
        <h1>拦截日志</h1>
        <p>实时显示被 Clatch 拦截的出站请求（真实客户端为独立窗口，关闭即清空）。</p>
      </div>
      ${button('clearLogs', '清空', '', 'sm', !demo.events.length)}
    </div>
    <div class="inputrow">
      <label class="search">${icon('search')}<input type="search" id="log-find" placeholder="搜索应用、IP 或端口" aria-label="搜索拦截日志"></label>
    </div>
    <div class="panel section" id="log-results">${renderLogs(demo.events)}</div>
  </div>`;
}

function renderLogs(events) {
  if (!events.length) return '<p class="empty">当前没有拦截记录</p>';
  return events.map(([ip, proto, port, app, ago]) => `
    <button type="button" class="entry" data-do="logInspect:${ip}">
      <span class="inline">${box('block', 'rose', 15)}${esc(app)}</span>
      <span class="protocol mono">${ip}:${port}</span>
      <span class="reason">${proto} · 不在直连名单</span>
      <time>${time(demo.observed - ago * 1000)}</time>
      ${icon('right', 15)}
    </button>`).join('');
}

// =========================================================================
// IPv4 / Domain Parsing & Lookup Logic
// =========================================================================

function parsePrefix(text) {
  const [ip, rawBits, ...extra] = text.trim().split('/');
  const validOctet = part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255;
  const octets = ip.split('.');
  if (extra.length || octets.length !== 4 || !octets.every(validOctet)) return null;
  if (rawBits !== undefined && !/^(?:[1-9]|[12]\d|3[0-2])$/.test(rawBits)) return null;
  const bits = Number(rawBits || 32);
  const start = octets.reduce((num, part) => num * 256 + Number(part), 0);
  const count = 2 ** (32 - bits);
  if (start % count !== 0) return null;
  return { ip, cidr: `${ip}/${bits}`, start, count, end: start + count - 1 };
}

function isDomain(text) {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(text);
}

const shortIP = cidr => cidr.endsWith('/32') ? cidr.slice(0, -3) : cidr;
const formatIP = val => [24, 16, 8, 0].map(s => (val >>> s) & 255).join('.');
const spanLabel = cidr => {
  const { count } = parsePrefix(cidr);
  return count === 1 ? '单个地址' : `网段 · 含 ${count.toLocaleString('zh-CN')} 个地址`;
};

function allRules() {
  const builtins = isWin() ? ['127.0.0.0/8'] : ['127.0.0.0/8', '192.168.50.0/24'];
  const followedIPs = Object.values(demo.followed).flat().map(ip => `${ip}/32`);
  return [...builtins, ...demo.entries, ...(demo.geo || []), ...followedIPs].map(parsePrefix).filter(Boolean);
}

function matchRule(prefix) {
  return allRules().filter(r => r.start <= prefix.start && r.end >= prefix.end).sort((a, b) => a.count - b.count)[0];
}

function runLookup(raw) {
  const valueStr = raw.trim().replace(/\.$/, '').toLowerCase();
  demo.lookupInput = valueStr;
  demo.lookupError = '';
  demo.lookupResult = null;
  if (!valueStr) {
    demo.lookupError = isMac() ? '请输入 IPv4 地址或完整域名。' : '请输入单个 IPv4 地址。';
    render();
    return;
  }
  const single = !valueStr.includes('/') ? parsePrefix(valueStr) : null;
  if (single) {
    const hit = matchRule(single);
    demo.lookupResult = { kind: 'ip', ip: single.ip, rule: hit ? hit.cidr : '' };
    render();
    return;
  }
  if (isMac() && isDomain(valueStr)) {
    const known = detectedNodes.find(n => n.host === valueStr);
    const ips = known ? known.ips : ['203.0.113.55'];
    demo.lookupResult = {
      kind: 'domain',
      host: valueStr,
      ips: ips.map(ip => {
        const hit = matchRule(parsePrefix(ip));
        return { ip, rule: hit ? hit.cidr : '' };
      }),
    };
    render();
    return;
  }
  // Exact, context-accurate error message (never misleading CIDR hint for single IP!)
  demo.lookupError = isMac()
    ? '请输入单个 IPv4 地址（如 203.0.113.8）或不含端口的完整域名（如 node.example.org）。'
    : '请输入单个 IPv4 地址（如 203.0.113.8），不支持网段或域名。';
  render();
}

// =========================================================================
// Actions & Modals
// =========================================================================

function showDetails() {
  const holding = demo.state === 'hold';
  const unknown = demo.state === 'uncertain';
  const pairs = holding
    ? [['当前状态', '已暂停'], ['预计恢复时间', time(demo.deadline)], ['重启后', '自动恢复防护']]
    : unknown
      ? [['失败原因', '系统拒绝读取规则'], ['建议操作', '在本机完成管理员授权后重新核验']]
      : [
          ['包过滤器', `${pf().engine} · 已启用`],
          ['防护范围', pf().scope],
          ['代理接口', pf().iface],
          ['自定义直连', `${demo.entries.length} 条`],
          ['公网 IPv6', '阻断'],
          ['上次核验', time(demo.checked)],
        ];
  modal(holding ? '暂停详情' : '规则详情', rows(pairs) +
    (isWin() ? notice('核验仅确认 WFP 规则已生效，请手动测试代理与直连。') : ''));
}

function networkDetails() {
  modal('连接检查结果', `<p>检查于 ${time(demo.probed)}，默认使用 DNS 与 HTTPS 探测。</p>
    <div class="panel">${checks.map(([name, g, c, desc], i) =>
      value(g, name, desc, demo.offline && i === 0 ? '<span class="pill bad">超时</span>' : '<span class="pill ok">正常</span>', c)).join('')}</div>
    ${demo.offline
      ? notice('代理探测超时，直连防护仍正常生效。请检查代理软件或用下方地址排查确认节点 IP 已放行。', 'amber')
      : notice('连接检查与防火墙规则核验相互独立，均已通过。')}`);
}

function pauseModal() {
  let mins = 15;
  modal('暂停防护', `${notice(`${pf().scope}将暂时允许直连公网。到期后会自动恢复，也可随时手动恢复。`, 'amber')}
    <div class="presets" id="pause-presets">
      ${[5, 15, 30, 60].map(m => `<button type="button" data-min="${m}" aria-pressed="${m === 15}">${m === 60 ? '1 小时' : m + ' 分钟'}</button>`).join('')}
    </div>
    <label>自定义分钟数<input type="number" name="minutes" min="1" max="1440" value="15" required></label>`,
    '确认暂停', data => {
      const m = Number(data.get('minutes'));
      if (!Number.isInteger(m) || m <= 0 || m > 1440) return modalError('请输入 1 到 1440 之间的整数分钟数。');
      demo.state = 'hold';
      demo.deadline = Date.now() + m * 60000;
      navigate('home');
      toast(`已暂停防护 ${m} 分钟`);
    }, { warn: true });
  $('#pause-presets').onclick = e => {
    const btn = e.target.closest('[data-min]');
    if (!btn) return;
    mins = Number(btn.dataset.min);
    dialog.querySelectorAll('#pause-presets button').forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
    dialog.querySelector('input[name=minutes]').value = String(mins);
  };
}

function recheck() {
  if (demo.checking) return;
  demo.checking = true;
  render();
  setTimeout(() => {
    demo.checking = false;
    demo.checked = Date.now();
    demo.probed = Date.now();
    render();
    toast(isWin() ? '规则核验通过' : demo.offline ? '代理访问仍超时，直连防护已生效' : '代理、直连和域名解析均正常');
  }, 500);
}

function addEntryModal(initial = '') {
  modal('添加直连地址', `<label>IPv4 地址或对齐的 CIDR 网段<input name="ip" value="${esc(initial)}" placeholder="例如 203.0.113.8 或 192.0.2.0/24" required autocomplete="off"></label>
    <p>名单内的地址可被所有应用在任意端口直连。</p>`,
    isWin() ? '加入草稿' : '放行此地址', data => {
      const p = parsePrefix(data.get('ip'));
      if (!p) return modalError('请输入有效的 IPv4 地址或对齐的 CIDR 网段（如 192.0.2.0/24）。');
      const hit = matchRule(p);
      if (hit) return modalError(`已由 ${hit.cidr} 覆盖，无需重复添加。`);
      demo.entries = [p.cidr, ...demo.entries];
      if (!isWin()) demo.savedEntries = [...demo.entries];
      dialog.close();
      if (demo.page === 'home' && demo.lookupResult) runLookup(demo.lookupInput);
      else render();
      toast(isWin() ? `已加入草稿：${shortIP(p.cidr)}` : `已允许直连：${shortIP(p.cidr)}`);
    });
}

function quickAllowIP(ip) {
  const cidr = `${ip}/32`;
  modal('允许直连此 IP？', `${rows([['目标地址', ip], ['影响范围', pf().scope]])}
    ${notice('所有应用均可直连此地址的任意端口。', 'amber')}`,
    '确认放行', () => {
      if (!demo.entries.includes(cidr)) demo.entries = [cidr, ...demo.entries];
      if (!isWin()) demo.savedEntries = [...demo.entries];
      dialog.close();
      if (demo.page === 'home' && demo.lookupResult) runLookup(demo.lookupInput);
      else render();
      toast(`已放行 ${ip}`);
    }, { warn: true });
}

function removeEntryModal(cidr) {
  if (!isWin() && demo.entries.length <= 1 && !demo.geo?.length) {
    return modal('至少保留一条直连地址', '<p>这是最后一条直连规则，请先添加新的代理服务器地址再移除。</p>');
  }
  modal('移除此条目？', `${rows([['将移除', shortIP(cidr)], ['范围', spanLabel(cidr)]])}
    ${notice('移除后，依赖该地址的代理可能断开。', 'amber')}`,
    '确认移除', () => {
      demo.entries = demo.entries.filter(c => c !== cidr);
      if (!isWin()) demo.savedEntries = [...demo.entries];
      dialog.close();
      render();
      toast(`已移除 ${shortIP(cidr)}`);
    }, { danger: true });
}

function followDomainModal(host) {
  const node = detectedNodes.find(n => n.host === host);
  const ips = node ? node.ips : ['203.0.113.55'];
  modal('持续同步此节点域名？', `${rows([['节点域名', host], ['当前解析', ips.join(', ')]])}
    ${notice('后台守护将信任系统 DNS 的后续 IPv4 变更并自动放行。退出桌面端后仍生效，请仅授权你信任的域名。', 'amber')}`,
    '授权同步', () => {
      demo.followed[host] = ips;
      dialog.close();
      if (demo.page === 'home' && demo.lookupResult) runLookup(demo.lookupInput);
      else render();
      toast(`已开始同步 ${host}`);
    }, { warn: true });
}

function importNodesModal() {
  const items = detectedNodes.map(n => {
    const followed = !!demo.followed[n.host];
    const allAllowed = n.ips.every(ip => !!matchRule(parsePrefix(ip)));
    const status = followed
      ? '<span class="pill ok">已同步</span>'
      : allAllowed
        ? '<span class="pill ok">已放行</span>'
        : '<span class="pill bad">未放行</span>';
    const act = followed
      ? button(`unfollow:${n.host}`, '停止同步', '', 'sm')
      : !allAllowed
        ? (demo.watchEnabled
            ? button(`follow:${n.host}`, '放行并同步', 'plus', 'sm')
            : button(`quickAllow:${n.ips[0]}`, '放行 IP', 'plus', 'sm'))
        : (!followed && demo.watchEnabled ? button(`follow:${n.host}`, '持续同步', '', 'sm') : '');
    return `<div class="setting-row">
      <div class="setting-text">
        <b class="mono">${esc(n.host)} ${status}</b>
        <small>当前解析：${n.ips.join(', ')}</small>
      </div>
      <div class="setting-control">${act}</div>
    </div>`;
  }).join('');
  modal('从本机代理配置读取节点', `<p>仅从运行中的 Mihomo / Clash 进程或本机常见配置目录读取服务器地址，不保存订阅链接或凭据。使用其他代理时请直接手动添加。</p>
    <div class="panel">${items}</div>
    ${!demo.watchEnabled ? notice('开启「设置 → 后台守护」后，可为节点域名启用 IPv4 自动同步。') : ''}`);
}

function unfollowDomainModal(host) {
  modal('停止同步此域名？', `${rows([['节点域名', host]])}
    ${notice('仅撤销该域名的动态地址，可能导致正在使用的代理断开。', 'amber')}`,
    '停止同步', () => {
      delete demo.followed[host];
      dialog.close();
      if (demo.page === 'home' && demo.lookupResult) runLookup(demo.lookupInput);
      else render();
      toast(`已停止同步 ${host}`);
    }, { danger: true });
}

function setupModal() {
  modal('启用 Clatch 防护', `<p>填写代理服务器的远端公网 IPv4 地址（不要填 127.0.0.1 或端口）。</p>
    <label>代理服务器 IPv4<input name="ip" value="198.51.100.10" required autocomplete="off"></label>
    ${notice(isWin() ? 'Windows 应用后立即生效，无自动回滚。' : '将开启 10 分钟试用，测试常用应用后点击「保留防护」即可长期生效。', 'amber')}`,
    isWin() ? '应用并启用' : '开始 10 分钟试用', data => {
      const p = parsePrefix(data.get('ip'));
      if (!p || data.get('ip').includes('/')) return modalError('请输入单个代理服务器 IPv4 地址。');
      demo.entries = [p.cidr];
      demo.savedEntries = [p.cidr];
      demo.events = sampleBlocks;
      if (isWin()) {
        demo.state = 'verified';
        demo.checked = Date.now();
        navigate('home');
        toast('已启用保护并核验规则');
      } else {
        demo.state = 'trial';
        demo.deadline = Date.now() + 10 * 60000;
        demo.checked = Date.now();
        navigate('home');
        toast('已开始 10 分钟试用');
      }
    }, { warn: true });
}

function updateCountdown() {
  if (!demo.deadline) return;
  const sec = Math.ceil((demo.deadline - Date.now()) / 1000);
  if (sec <= 0) {
    demo.deadline = 0;
    demo.state = demo.state === 'trial' ? 'new' : 'verified';
    render();
    toast(demo.state === 'new' ? '试用到期已自动回滚' : '暂停已到期，防护已恢复');
    return;
  }
  const el = $('[data-clock]');
  if (el) el.textContent = `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;
}

const actions = {
  go: navigate,
  close: () => dialog.close(),
  demo: selectDemo,
  recheck,
  verifyRules: () => { demo.checked = Date.now(); render(); toast('系统规则核验通过'); },
  details: showDetails,
  network: networkDetails,
  pause: pauseModal,
  resume: () => { demo.state = 'verified'; demo.deadline = 0; render(); toast('已恢复防护并核验通过'); },
  repairPF: () => modal('恢复防护？', notice('将按已保存策略重新加载 macOS PF 主规则集并核验，请先确保 TUN 代理已连接。', 'amber'), '恢复防护', () => {
    demo.state = 'verified'; demo.checked = Date.now(); dialog.close(); render(); toast('已重载 PF 并恢复防护');
  }, { warn: true }),
  authorize: () => { demo.state = 'verified'; demo.checked = Date.now(); render(); toast('授权成功，防护已核验'); },
  setup: setupModal,
  keep: () => { demo.state = 'verified'; demo.deadline = 0; render(); toast('已确认保留防护'); },
  rollback: () => { demo.state = 'new'; demo.deadline = 0; demo.entries = []; render(); toast('已立即回滚'); },
  importNodes: importNodesModal,
  quickAllow: quickAllowIP,
  follow: followDomainModal,
  unfollow: unfollowDomainModal,
  add: () => addEntryModal(),
  remove: removeEntryModal,
  inspectEntry: ip => { navigate('home'); runLookup(ip); },
  logInspect: ip => { navigate('home'); runLookup(ip); },
  clearLogs: () => { demo.events = []; render(); toast('已清空拦截日志'); },
  updateGeo: () => modal('更新 GeoIP CN？', notice('将下载最新 CN 网段并校验 SHA-256，保留全部自定义条目。'), '确认更新', () => {
    demo.geoUpdate = false; demo.geo = ['192.0.2.224/28', '203.0.113.192/27', '198.51.100.128/26']; dialog.close(); render(); toast('GeoIP CN 已更新');
  }),
  removeGeo: () => modal('移除 GeoIP CN？', notice('仅从草稿移除 CN 分组，自定义条目不受影响。', 'amber'), '移除分组', () => {
    demo.geo = null; dialog.close(); render(); toast('已从草稿移除 GeoIP CN');
  }, { warn: true }),
  toggleBulk: () => { demo.listBulk = !demo.listBulk; render(); },
  saveBulk: () => {
    const lines = ($('#bulk-text')?.value || '').split('\n').map(s => s.trim()).filter(Boolean);
    const parsed = lines.map(parsePrefix);
    if (parsed.some(p => !p)) return toast('草稿中有无效的 IPv4 或未对齐网段，请检查');
    demo.entries = parsed.map(p => p.cidr);
    demo.listBulk = false;
    render();
    toast('已更新草稿，点「应用更改…」后生效');
  },
  applyWin: () => modal('应用白名单更改？', notice('将立即写入 Windows WFP 过滤规则，无自动回滚。', 'amber'), '确认应用', () => {
    demo.savedEntries = [...demo.entries]; demo.checked = Date.now(); dialog.close(); render(); toast('更改已应用并核验');
  }, { warn: true }),
  // Settings actions
  setTheme: mode => { demo.themeMode = mode; render(); },
  toggleOpt: key => { demo[key] = !demo[key]; render(); },
  toggleWatch: () => {
    const turningOn = !demo.watchEnabled;
    modal(turningOn ? '启用后台守护？' : '停用后台守护？',
      notice(turningOn
        ? '授权后将开机自动运行，每 3 秒核验并修复 PF 规则与可信 TUN。暂停防护期间不会自动修复。'
        : '停止自动巡检与修复，并移除开机任务。现有 PF 规则保持不变。', 'amber'),
      turningOn ? '确认启用' : '确认停用', () => {
        demo.watchEnabled = turningOn; dialog.close(); render();
        toast(turningOn ? '后台守护已启用' : '后台守护已停用');
      }, { warn: true });
  },
  toggleReconnect: () => {
    demo.fastReconnect = !demo.fastReconnect;
    render();
    toast(demo.fastReconnect ? '已开启切网快速重连' : '已关闭切网快速重连');
  },
  checkUpdate: () => {
    demo.updateState = 'checking';
    render();
    setTimeout(() => {
      demo.updateState = demo.componentUpdate ? 'available' : 'latest';
      render();
    }, 550);
  },
  installUpdate: () => modal('更新并重启 Clatch？', '<p>将下载 v0.15.0 并校验签名后自动重启，防护规则保持不变。</p>', '立即更新', () => {
    demo.appVersion = 'v0.15.0'; demo.updateState = 'idle'; demo.componentUpdate = false; dialog.close(); render(); toast('已更新至 v0.15.0');
  }),
  upgradeComponents: () => modal('升级本机组件？', '<p>使用随 App 提供的版本升级 CLI 和 Clatch Sentinel，只需一次管理员授权，现有配置与规则不变。</p>', '确认升级', () => {
    demo.componentUpdate = false; dialog.close(); render(); toast('本机组件已升级并通过核验');
  }),
  elevate: () => { demo.admin = true; render(); toast('已切换至管理员模式'); },
  disableWin: () => modal('解除网络保护？', notice('将移除 Clatch 的 WFP 规则，应用随后可直接联网。', 'amber'), '解除保护', () => {
    demo.state = 'new'; dialog.close(); navigate('home'); toast('已解除保护');
  }, { danger: true }),
  quitApp: () => modal('退出客户端？', '<p>退出桌面端后，已安装的防护规则与后台守护仍然继续生效。</p>', '退出客户端', () => {
    dialog.close(); toast('（演示模式）真实客户端将在此退出');
  }),
};

document.addEventListener('click', event => {
  const control = event.target.closest('[data-do]');
  if (!control || control.disabled) return;
  const idx = control.dataset.do.indexOf(':');
  const key = idx < 0 ? control.dataset.do : control.dataset.do.slice(0, idx);
  const arg = idx < 0 ? '' : control.dataset.do.slice(idx + 1);
  if (actions[key]) actions[key](arg);
});

main.addEventListener('input', event => {
  if (event.target.id === 'lookup-input') {
    demo.lookupInput = event.target.value;
    if (demo.lookupError) {
      demo.lookupError = '';
      const errEl = $('#lookup-error');
      if (errEl) errEl.textContent = '';
    }
  } else if (event.target.id === 'list-find') {
    demo.listFilter = event.target.value;
    const el = $('#list-results');
    if (el) el.innerHTML = renderEntries(demo.listFilter);
  } else if (event.target.id === 'log-find') {
    const q = event.target.value.trim().toLowerCase();
    const matches = demo.events.filter(row => row.join(' ').toLowerCase().includes(q));
    const el = $('#log-results');
    if (el) el.innerHTML = renderLogs(matches);
  }
});

main.addEventListener('change', event => {
  if (event.target.id === 'lang-select') {
    demo.language = event.target.value;
    toast('语言设置已更新（演示保持中文文案）');
  }
});

main.addEventListener('submit', event => {
  if (event.target.id !== 'lookup-form') return;
  event.preventDefault();
  runLookup(new FormData(event.target).get('target') || '');
});

render();
setInterval(updateCountdown, 1000);
