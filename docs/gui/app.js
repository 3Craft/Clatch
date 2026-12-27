// Local interaction model only. No privileged bridge, network requests or persistence.
'use strict';

const paths = {
  shield: 'M12 2 3.5 5.3v6.2C3.5 16.7 7 20 12 22c5-2 8.5-5.3 8.5-10.5V5.3Z M8.5 11.8l2.4 2.4 4.8-5',
  list: 'M9 5h12M9 12h12M9 19h12M3 5l1 1 2-2M3 12l1 1 2-2M3 19l1 1 2-2',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  laptop: 'M4 16V5q0-1 1-1h14q1 0 1 1v11M2 17h20l-1 2q-.5 1-2 1H5q-1.5 0-2-1Z',
  router: 'M4 11h16q2 0 2 2v5q0 2-2 2H4q-2 0-2-2v-5q0-2 2-2ZM5 11V4m14 7V4M6 15.5h.1m4 0h.1m4 0h4',
  down: 'm6 9 6 6 6-6',
  right: 'm9 5 7 7-7 7',
  back: 'm15 5-7 7 7 7',
  moon: 'M20.6 14A9 9 0 0 1 10 3.4 9 9 0 1 0 20.6 14Z',
  sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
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
  download: 'M12 3v12m-5-5 5 5 5-5M4 15v4q0 2 2 2h12q2 0 2-2v-4',
};
const icon = (key, n = 18) => `<svg class="icon" width="${n}" height="${n}" aria-hidden="true"
  viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${key === 'pause' ? 3 : 1.8}"
  stroke-linecap="round" stroke-linejoin="round"><path d="${paths[key]}"/></svg>`;
const box = (key, color = '', n = 21) => `<span class="box-icon ${color}">${icon(key, n)}</span>`;
const button = (action, label, glyph, style = '') =>
  `<button type="button" class="btn ${style}" data-do="${action}">${glyph ? icon(glyph) : ''}${label}</button>`;
const link = (action, label, arrow = 'right') =>
  `<button type="button" class="link" data-do="${action}">${label}${arrow ? icon(arrow, 15) : ''}</button>`;
const tool = (action, label, glyph, style = '') =>
  `<button type="button" class="tool ${style}" aria-label="${label}" title="${label}" data-do="${action}">${icon(glyph, 19)}</button>`;
const notice = (message, color = '') =>
  `<div class="notice ${color}">${icon(color ? 'alert' : 'info')}<span>${message}</span></div>`;
const rows = pairs => `<dl>${pairs.map(([k, v]) => `<div class="row"><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const value = (glyph, title, caption, end, color = '') =>
  `<div class="value">${box(glyph, color, 19)}<div><b>${title}</b><small>${caption}</small></div>${end}</div>`;
const section = (title, action = '') => `<div class="heading"><h2>${title}</h2>${action}</div>`;
const $ = selector => document.querySelector(selector);
const main = $('main');
const dialog = $('dialog');
const time = millis => new Date(millis).toTimeString().slice(0, 8);

const platforms = {
  mac: { name: 'macOS', scope: '这台 Mac', engine: 'PF', interface: '代理隧道 utun5' },
  win: { name: 'Windows', scope: '这台电脑的所有网卡', engine: 'WFP', interface: '本机 HTTP / SOCKS 代理' },
  linux: { name: 'Linux', scope: '经此网关上网的设备', engine: 'TCX + nftables', interface: '网关接口 enp1s0' },
};
const checks = [
  ['代理访问', 'globe', '', '通过代理测试 HTTPS 访问'],
  ['直连访问', 'direct', 'sky', '测试允许直连的 HTTPS 地址'],
  ['域名解析', 'dns', 'lilac', '检查 DNS 查询能否得到预期响应'],
];
const pages = {
  home: ['防护概览', 'shield'],
  list: ['直连名单', 'list'],
  inspect: ['诊断', 'pulse'],
};
const samples = [
  ['203.0.113.86', 'TCP', 443, 12],
  ['192.0.2.128', 'UDP', 443, 68],
  ['198.51.100.24', 'TCP', 80, 125],
  ['203.0.113.81', 'TCP', 443, 160],
  ['192.0.2.48', 'UDP', 53, 177],
  ['198.51.100.50', 'TCP', 443, 264],
];
function example(platform, scenario) {
  const fresh = scenario === 'new';
  const entries = ['198.51.100.10/32', '198.51.100.11/32', '192.0.2.0/28'];
  if (platform === 'win') entries.push('192.168.50.1/32');
  return {
    platform, scenario, page: 'home', entries: fresh ? [] : entries,
    state: scenario === 'offline' ? 'verified' : scenario,
    offline: scenario === 'offline', checked: Date.now(), probed: Date.now(), observed: Date.now(),
    events: fresh ? [] : samples, deadline: 0, checking: false,
  };
}
let demo = example('mac', 'verified');
const platform = () => platforms[demo.platform];
const windows = () => demo.platform === 'win';
const gateway = () => demo.platform === 'linux';
const live = () => demo.state === 'verified';
const locked = () => !live() && demo.state !== 'trial';
const device = () => gateway() ? 'router' : 'laptop';
const scope = () => platform().scope;
let dark = matchMedia('(prefers-color-scheme: dark)').matches;
let toastTimer;

function toast(text) {
  clearTimeout(toastTimer);
  $('#toast').textContent = text;
  if (text) toastTimer = setTimeout(() => { $('#toast').textContent = ''; }, 3000);
}

function render() {
  const tab = demo.page === 'logs' ? 'inspect' : demo.page;
  document.title = `Clatch · ${pages[tab][0]}（交互演示）`;
  $('nav').innerHTML = Object.entries(pages).map(([id, [title, glyph]]) =>
    `<button data-do="go:${id}" ${id === tab ? 'aria-current="page"' : ''}>${icon(glyph, 19)}${title}</button>`
  ).join('');
  renderTools();
  main.innerHTML = { home: homePage, inspect: diagnostics, list: directList, logs: logPage }[demo.page]();
  updateCountdown();
}

function renderTools() {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  $('#tools').innerHTML = `<button class="chip" data-do="demo" aria-haspopup="dialog">
    ${icon(device(), 17)}${platform().name} 演示${icon('down', 14)}</button>` +
    tool('theme', dark ? '切换到浅色' : '切换到深色', dark ? 'sun' : 'moon');
}

function navigate(page) {
  toast('');
  dialog.close();
  demo.page = page;
  render();
  main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

function modal(title, html, submit, onSubmit, options = {}) {
  toast('');
  dialog.innerHTML = `<div class="modal-header"><h2 id="heading">${title}</h2>${tool('close', '关闭', 'close')}</div>
    <form>${html}<div role="alert" class="error"></div>
      <div class="actions">
        ${submit ? button(options.back || 'close', options.back ? '上一步' : '取消') : ''}
        <button type="submit" class="btn ${options.warn ? 'caution' : 'primary'}">${submit || '完成'}</button>
      </div>
    </form>`;
  dialog.querySelector('form').onsubmit = event => {
    event.preventDefault();
    if (onSubmit) onSubmit(new FormData(event.target));
    else dialog.close();
  };
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  (dialog.querySelector('input:not([type=checkbox]),select') || dialog.querySelector('.tool')).focus();
}
const error = message => { $('dialog .error').textContent = message; };

function selectDemo() {
  const choices = { verified: '正常防护', new: '首次启用', offline: '代理访问失败', uncertain: '没有核验权限' };
  const opts = (map, selected) => Object.entries(map).map(([id, label]) =>
    `<option value="${id}" ${id === selected ? 'selected' : ''}>${label}</option>`).join('');
  modal('切换演示情境', `<p>仅使用示例数据，不会更改设备。切换后会重置本次演示中的操作。</p>
    <label>运行平台<select name="platform">${opts(Object.fromEntries(Object.entries(platforms).map(([id,p]) => [id,p.name])), demo.platform)}</select></label>
    <label>起始状态<select name="scene">${opts(choices, demo.scenario)}</select></label>`,
    '开始演示', data => {
      demo = example(data.get('platform'), data.get('scene'));
      navigate('home');
    });
  const sync = () => {
    const win = $('select[name=platform]').value === 'win';
    const scene = $('select[name=scene]');
    scene.querySelector('[value=offline]').disabled = win;
    if (win && scene.value === 'offline') scene.value = 'verified';
  };
  $('select[name=platform]').onchange = sync;
  sync();
}

function hero() {
  const primary = (key, label, glyph) => button(key, label, glyph, 'primary');
  const countdown = '<b data-clock></b>';
  const intro = {
    verified: ['防护已生效',
      gateway() ? `${scope()}，只能直连获准的公网地址。` : '即使代理断开，也会拦截名单外的公网直连。',
      recheckButton() + (windows() ? button('go:inspect', '查询地址', 'search') : button('pause', '暂停防护', 'pause')) + link('details', '核验详情')],
    hold: ['防护已暂停', `名单外的请求可能直连。将在 ${countdown} 后尝试恢复。`, primary('resume', '立即恢复', 'play') + link('details', '暂停详情')],
    uncertain: ['无法确认防护状态', '读取系统规则需要权限。请授权后重新核验。', primary('authorize', '授权并核验', 'shield') + link('details', '查看原因')],
    new: ['防止意外直连', `为${scope()}启用防护。请先准备好代理服务器的 IPv4 地址。`, primary('setup', '开始设置', 'shield')],
    trial: ['等待确认', `新规则已临时生效，${countdown} 后将自动回滚。`, primary('keep', '保留防护', 'check') + button('rollback', '立即回滚') + link('details', '核验详情')],
  }[demo.state];
  return `<section class="hero ${demo.state}">${$('#emblem').innerHTML}
    <div class="lead"><h1>${intro[0]}</h1><p>${intro[1]}</p>
      <div class="actions">${intro[2]}</div></div></section>`;
}

function recheckButton() {
  const label = windows() ? '重新核验' : '检查连接';
  return demo.checking ? `<button class="btn primary" data-busy disabled>${icon('refresh')}检查中…</button>` :
    button('recheck', label, 'refresh', 'primary');
}

function checkStatus(i) {
  if (locked() || demo.checking) return `<span class="status wait">${demo.checking ? '检查中' : '未检查'}</span>`;
  if (i === 0 && demo.offline) return '<span class="status problem">失败</span>';
  return '<span class="status">正常</span>';
}

function checkStrip() {
  const items = windows() ? [
    ['所有网卡', 'laptop', '', '已覆盖'], ['本机回环', 'router', 'sky', '允许'], ['公网 IPv6', 'shield', 'lilac', '阻断'],
  ] : checks;
  return `<section class="checks" aria-label="${windows() ? '防护范围' : '连接检查'}">
    ${items.map(([name, glyph, color, result], i) =>
      `<button class="check" data-do="${windows() ? 'details' : 'network'}">
        ${box(glyph, color)}<b>${name}</b>${windows() ? `<span class="status">${result}</span>` : checkStatus(i)}${icon('right', 15)}
      </button>`).join('')}</section>`;
}

function recent(events) {
  if (!events.length) return '<p class="empty">本次会话没有拦截记录</p>';
  return events.map(([ip, protocol, port, ago]) =>
    `<button class="entry" data-do="record:${ip}">
      <span class="inline">${box('block', 'rose', 16)}${ip}</span>
      <span class="protocol">${protocol} · ${port}</span>
      <span class="reason">未获准直连</span>
      <time>${time(demo.observed - ago * 1000)}</time>${icon('right', 16)}
    </button>`).join('');
}

function overview() {
  if (windows()) return section('允许直连的地址', link('go:list', '查看全部')) +
    (demo.entries.slice(0, 3).map(cidr => value('direct', shortIP(cidr), spanLabel(cidr), link(`query:${shortIP(cidr)}`, '查看'))).join('')
      || '<p class="empty">只允许本机回环地址</p>');
  if (gateway()) return section('网关出口', link('details', '查看详情')) + rows([
    ['受保护的接口', platform().interface], ['保护范围', scope()], ['累计拦截', '1,284 个数据包'],
  ]);
  return section('最近拦截', link('go:logs', '查看全部')) + recent(demo.events.slice(0, 3));
}

function helpPanel() {
  const instructions = {
    new: [
      ['router', '沿用现有代理', windows() ? '请让应用使用本机 HTTP 或 SOCKS 代理。所有网卡都会受限。' : 'Clatch 不提供代理，请先确认你的代理可以联网。'],
      ['list', '核对允许直连的地址', '包括代理服务器，以及需要直连的 DNS 和局域网服务。'],
      ['shield', '检查防护', windows() ? '请在本机操作。Windows 没有自动回滚，应用后请手动测试网络。' :
        '先试用规则，检查连接。未按时确认会自动回滚。'],
    ],
    hold: [
      ['pause', '暂停范围', scope()],
      ['router', '代理设置保持不变', '暂停期间，Clatch 不再阻止意外直连。'],
      ['shield', '恢复后重新核验', '倒计时结束后请确认防护状态，或现在就恢复。'],
    ],
    uncertain: [
      ['info', '系统拒绝了读取请求', '尚未取得有效的规则核验结果。请在本机完成系统授权。'],
      ['list', '保留当前配置', '核验前暂时不能修改直连名单。'],
      ['shield', '核验防护规则', '核验只读取系统规则，不会关闭防护或改写配置。'],
    ],
  };
  return section(demo.state === 'new' ? '启用前准备' : '需要注意') +
    instructions[demo.state].map(([glyph, name, caption]) => value(glyph, name, caption, '')).join('');
}

function homePage() {
  const warning = demo.offline ? notice('代理访问失败，防护仍在生效。请检查代理服务和服务器地址。', 'amber') : '';
  return `${hero()}<div class="home">${locked() ? helpPanel() : warning + checkStrip() + overview()}</div>`;
}

function showDetails() {
  const holding = demo.state === 'hold';
  const unknown = demo.state === 'uncertain';
  const evidence = holding ? [['已暂停', '仅暂停出口防护'], ['预计恢复时间', time(demo.deadline)], ['重启后', '恢复防护']] :
    unknown ? [['失败原因', '系统拒绝读取规则'], ['错误代码', 'PERMISSION_DENIED']] :
    [['核验结果', '生效规则与配置一致'], ['核验时间', time(demo.checked)], ['公网 IPv6', '阻断'],
      ['自定义直连', `${demo.entries.length} 条`], [windows() ? '应用连接方式' : '运行接口', platform().interface]];
  modal(holding ? '暂停详情' : '核验详情', `${rows([['保护范围', scope()], ...evidence])}
    ${windows() ? notice('核验只确认规则是否生效。请分别测试代理和直连访问。') : ''}
    <details><summary>技术信息</summary><p>${platform().name} · ${platform().engine}<br>${windows() ? 'windows verify' : holding ? 'status' : 'status / guard verify'}</p></details>`);
}

function networkDetails() {
  const result = i => demo.offline && i === 0 ? '请求超时' : '通过';
  modal('连接检查', `<p>${time(demo.probed)} 的检查结果，仅代表本次测试的目标。</p>
    <div>${checks.map(([title, glyph, color, desc], i) => value(glyph, title, desc, result(i), color)).join('')}</div>
    ${demo.offline ? notice('代理测试超时。先检查代理进程，再核对代理服务器 IP 是否在直连名单内。', 'amber') :
      notice('探测成功不代表所有应用都通过代理。防护状态以规则核验为准。')}`,
    '查看诊断', () => navigate('inspect'));
}

function recheck() {
  if (demo.checking) return;
  const target = demo;
  target.checking = true;
  refreshResults();
  setTimeout(() => {
    target.checking = false;
    if (target !== demo || locked()) return;
    if (windows()) target.checked = Date.now();
    else target.probed = Date.now();
    refreshResults();
    if (!dialog.open) toast(windows() ? '已核验，规则与配置一致' : demo.offline ? '代理访问失败，直连防护仍然生效' : '代理、直连和域名解析检查均通过');
  }, 650);
}

function refreshResults() {
  const btn = $('[data-do=recheck], .btn[data-busy]');
  if (btn) btn.outerHTML = recheckButton();
  if (windows()) {
    if ($('#verified-at')) $('#verified-at').textContent = time(demo.checked);
    return;
  }
  main.querySelectorAll('.status').forEach((node, i) => { node.outerHTML = checkStatus(i); });
}

function pause() {
  modal('暂停防护', `${notice(`${scope()}将失去直连保护。代理断开时，应用可能直接访问公网。`, 'amber')}
    <label>暂停时长<select name="minutes">
      <option value="5">5 分钟</option><option value="15" selected>15 分钟</option><option value="60">1 小时</option>
    </select></label>
    <p>保留代理设置，到期或重启后恢复防护。可以随时提前恢复。</p>`,
    '确认暂停', data => {
      demo.state = 'hold';
      demo.deadline = Date.now() + Number(data.get('minutes')) * 60000;
      navigate('home');
    }, { warn: true });
}

function verified(message) {
  demo.state = 'verified';
  demo.deadline = 0;
  demo.checked = Date.now();
  demo.probed = Date.now();
  navigate('home');
  toast(message);
}

function updateCountdown() {
  if (!demo.deadline) return;
  const seconds = Math.ceil((demo.deadline - Date.now()) / 1000);
  if (seconds <= 0) {
    if (demo.state === 'trial') rollback();
    else verified('暂停已到期，防护已恢复并通过核验');
    return;
  }
  const clock = $('[data-clock]');
  if (clock) clock.textContent = [Math.floor(seconds / 60), seconds % 60].map(n => String(n).padStart(2, '0')).join(':');
}


// A deliberately small IPv4 model for the example data. Production uses CLI previews.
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

const shortIP = cidr => cidr.endsWith('/32') ? cidr.slice(0, -3) : cidr;
const formatIP = value => [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.');
const spanLabel = cidr => {
  const { count } = parsePrefix(cidr);
  return count === 1 ? '单个地址' : `网段，含 ${count.toLocaleString('zh-CN')} 个地址`;
};

function configuredRules() {
  const builtins = windows() ? ['127.0.0.0/8'] : ['127.0.0.0/8', '192.168.50.0/24'];
  return [...builtins, ...demo.entries, ...(demo.geo || [])].map(parsePrefix);
}

function matchRule(input) {
  return configuredRules().filter(rule => rule.start <= input.start && rule.end >= input.end)
    .sort((a, b) => a.count - b.count)[0];
}

function opensAllIPv4(prefix) {
  let next = 0;
  for (const rule of [...configuredRules(), prefix].sort((a, b) => a.start - b.start)) {
    if (rule.start > next) return false;
    next = Math.max(next, rule.end + 1);
  }
  return next === 2 ** 32;
}

function directList() {
  const edit = live() ? button('add', '添加地址', 'plus', 'primary') : link('go:home', '查看防护状态');
  const intro = '名单内的地址可以绕过代理直接访问。只添加你信任的地址。';
  const readOnly = live() ? '' : notice('当前仅可查看配置。请先返回概览完成防护核验。', 'amber');
  const sources = !windows() && live() ? `<div class="section">${section('批量管理')}
    <div class="panel">
      ${value('download', '代理服务器', '从代理配置中提取服务器 IP', link('import', '导入'))}
      ${value('globe', '中国大陆 IP 段', demo.geo ? `GeoIP CN，示例含 ${demo.geo.length} 个网段` : '按地区批量允许直连，默认关闭',
        (demo.geo ? tool('removeGeo', '移除地区分组', 'trash', 'destructive') : '') + link('geo', demo.geo ? '检查更新' : '预览'), 'sky')}
    </div></div>` : '';
  return `<div class="content">
    <div class="heading"><div><h1>直连名单</h1><p>${intro}</p></div>${edit}</div>
    ${readOnly}
    <div class="inputrow"><label class="search">${icon('search')}<input type="search" id="find" aria-label="筛选自定义地址" placeholder="筛选自定义地址或网段"></label></div>
    <div class="panel" id="results">${entries('')}</div>${sources}
    <p class="small section">${windows() ? '本机回环地址始终允许。这里的修改会影响所有网卡。' :
      '这里只列出自定义地址。回环和局域网另有规则，可到诊断中查询 IP。'}</p>
  </div>`;
}

function entries(filter) {
  const data = demo.entries.filter(cidr => cidr.includes(filter.trim()));
  if (!data.length) return `<p class="empty">${filter ? '没有匹配的自定义地址' : '尚未添加自定义地址'}</p>`;
  return data.map(cidr => value(cidr.endsWith('/32') ? 'direct' : 'router', shortIP(cidr), spanLabel(cidr),
    link(`query:${shortIP(cidr)}`, '查看', '') +
    (live() ? tool(`remove:${cidr}`, `移除 ${shortIP(cidr)}`, 'trash', 'destructive') : '')
  )).join('');
}

function editAddress(initial = '') {
  modal('添加直连地址', `<label>IPv4 地址或网段<input name="ip" value="${initial}" placeholder="例如 203.0.113.86" required autocomplete="off"></label>
    <p>一个 IP 只放行一个地址。也可输入网段，例如 192.0.2.0/28。请勿填写域名或代理端口。</p>`,
    '预览范围', data => {
      const prefix = parsePrefix(data.get('ip'));
      if (!prefix) return error('请填写有效的 IPv4 地址，或起始地址正确的 /1 至 /32 网段。');
      const hit = matchRule(prefix);
      if (hit) return error(`已由 ${hit.cidr} 覆盖，无需重复添加。`);
      if (opensAllIPv4(prefix)) {
        return error('与已有网段合并后会放行全部 IPv4 地址，请缩小范围。');
      }
      previewChange([prefix.cidr], 'add');
    });
}

function previewChange(items, operation, back) {
  const removing = operation === 'remove';
  const imported = operation === 'import';
  if (removing && !windows() && demo.entries.length === 1 && !demo.geo?.length) {
    return modal('需要保留一个地址', '<p>这是名单中最后一个 IPv4 地址。请先添加新的代理服务器地址，再移除这一条。</p>');
  }
  const prefix = parsePrefix(items[0]);
  const range = prefix.count > 1;
  const info = imported ? [['示例来源', 'Mihomo 配置'], ['提取到的新地址', items.map(shortIP).join('、')]] :
    [['目标', shortIP(prefix.cidr)], ['范围', spanLabel(prefix.cidr)],
      ...(range ? [['首尾地址', `${prefix.ip} – ${formatIP(prefix.end)}`]] : [])];
  const caption = removing ? '移除后，未被其他规则覆盖的地址将无法直连。如果这是代理服务器，代理可能断开。' :
    '即使代理断开，所有应用仍可直连这些地址的任意端口。';
  const submit = removing ? '确认移除' : '允许直连';
  modal(removing ? '移除直连地址' : '确认直连范围', `${rows([...info, ['影响范围', scope()]])}
    ${notice(caption, 'amber')}
    ${!removing && prefix.count > 65536 ? '<label class="inline"><input type="checkbox" required>已核对大范围放行的首尾地址</label>' : ''}
    ${windows() ? windowsWarning() : ''}`, submit, () => {
      demo.entries = removing ? demo.entries.filter(item => !items.includes(item)) : [...items, ...demo.entries];
      applied(removing ? '已移除，规则已核验' : '已允许直连，规则已核验');
    }, { back: back || (!removing && !imported ? `add:${shortIP(prefix.cidr)}` : ''), warn: range || removing });
}

function applied(message) {
  demo.checked = Date.now();
  dialog.close();
  render();
  toast(message);
}

function importNodes() {
  const nodes = ['198.51.100.10/32', '203.0.113.40/32', '203.0.113.41/32'];
  const added = nodes.filter(cidr => !matchRule(parsePrefix(cidr)));
  if (!added.length) return modal('导入代理服务器', '<p>示例配置中的地址已在名单中，无需重复添加。</p>');
  previewChange(added, 'import');
}

function geoPreview() {
  // Synthetic documentation ranges, never real GeoIP data.
  const exampleRanges = ['192.0.2.224/28', '203.0.113.192/27', '198.51.100.128/26'];
  const current = demo.geo || [];
  const next = exampleRanges.slice(0, current.length ? 3 : 2);
  const added = next.filter(cidr => !current.includes(cidr));
  const summary = `<p>演示仅用文档保留地址代表 GeoIP CN 分组，不包含真实地区数据。</p>
    ${rows([['示例来源', 'V2Fly'], ['分组网段数', `${current.length} → ${next.length}`], ['新增', added.join('、') || '无'], ['保留自定义条目', demo.entries.length]])}`;
  if (!added.length) return modal('无需更新', summary);
  modal('预览地区直连范围', summary + notice('这些网段内的所有地址都将允许直连。更新分组不会移除自定义地址。', 'amber'),
    '应用分组', () => {
      demo.geo = next;
      applied('已更新地区分组，规则已核验');
    }, { warn: true });
}

function removeGeo() {
  if (!demo.entries.length) return modal('需要保留一个地址', '<p>请先添加代理服务器地址，再移除地区分组。</p>');
  modal('移除地区分组', rows([['将移除', demo.geo.join('、')], ['保留自定义条目', demo.entries.length]]) +
    notice('只有未被其他规则覆盖的地址会失去直连权限。', 'amber'), '确认移除', () => {
      delete demo.geo;
      applied('已移除地区分组，规则已核验');
    }, { warn: true });
}


function diagnostics() {
  const online = !locked();
  const scopeInfo = windows() ? '按配置判断，不会测试实际连接。' : '查询单个 IPv4 地址，查看是否允许直连。';
  const summary = online ? `<form class="inputrow" id="query">
    <label class="search">${icon('search')}<input type="search" name="ip" placeholder="输入 IPv4 地址" required autocomplete="off" aria-label="查询 IPv4 地址"></label>
    <button class="btn primary" type="submit">查询规则</button></form>
    <div id="invalid" class="error" role="alert"></div>
    <div class="panel">${value('shield', '防护规则', `已核验 · <span id="verified-at">${time(demo.checked)}</span>`, link('details', '查看详情'))}
      ${windows() ? value('laptop', '应用联网测试', '请通过本机 HTTP 或 SOCKS 代理打开网页，另行测试允许直连的地址。', '', 'sky') :
        checks.map(([name, glyph, color, caption], i) => value(glyph, name, demo.offline && i === 0 ? '请求超时。请检查代理服务和服务器地址。' : caption, checkStatus(i), color)).join('')}
    </div>` : notice('当前没有可用的核验结果。请先返回防护概览查看下一步。', 'amber');
  const logs = demo.platform === 'mac' && demo.state !== 'new' ?
    `<section class="section">${section('拦截记录', link('go:logs', '查看全部'))}
      <p>仅保留本次会话中的记录。选择一条记录可查看当时的请求和当前的规则。</p></section>` : '';
  return `<div class="content">
    <div class="heading"><div><h1>诊断</h1><p>${scopeInfo}</p></div>${online ? recheckButton() : link('go:home', '返回概览')}</div>
    ${summary}${logs}
  </div>`;
}

function logPage() {
  return `<div class="content">${link('go:inspect', icon('back', 16) + '诊断', '')}
    <h1>拦截记录</h1><p>仅显示本次会话。点击记录可查看当前规则。</p>
    <div class="inputrow"><label class="search">${icon('search')}
      <input type="search" id="find" aria-label="筛选拦截记录" placeholder="搜索 IP、协议或端口"></label></div>
    <div id="results">${recent(demo.events)}</div></div>`;
}

function showQuery(input, fromLog = false, singleOnly = false) {
  const prefix = parsePrefix(input);
  if (!prefix || (input.includes('/') && singleOnly)) {
    $('#invalid').textContent = '请输入单个 IPv4 地址，例如 203.0.113.86。';
    return;
  }
  if (prefix.count > 1) {
    return modal('直连网段', rows([['网段', prefix.cidr], ['范围', spanLabel(prefix.cidr)],
      ['首尾地址', `${prefix.ip} – ${formatIP(prefix.end)}`], ['作用范围', scope()]]) +
      notice('这是配置里的范围。可在诊断中输入单个地址查询具体规则。'));
  }
  const hit = matchRule(prefix);
  const event = fromLog && demo.events.find(([ip]) => ip === input);
  const eventInfo = event ? rows([['拦截时间', time(demo.observed - event[3] * 1000)],
    ['请求目标', `${event[0]} · ${event[1]} ${event[2]}`], ['当时的规则', '未获准直连']]) : '';
  const result = hit ? `允许直连，匹配 ${hit.cidr}。` : '未匹配允许的地址，直连会被拦截。';
  const reason = windows() ? '仅按当前配置判断，其他防火墙规则也可能阻止连接。' :
    hit?.cidr === '192.168.50.0/24' && demo.platform === 'mac' ? '局域网 DNS 端口仍受单独限制。' :
    '只解释直连规则。通过代理访问时，结果可能不同。';
  const canAdd = live() && !hit;
  modal(event ? '为什么被拦截？' : prefix.ip, `${eventInfo}
    ${locked() ? notice('当前无法确认生效规则。', 'amber') :
      `<div class="summary"><b>${windows() ? '配置预期' : '当前规则'}</b><br>${result}</div><p>${reason}</p>`}`,
    canAdd ? '预览放行范围' : null, canAdd ? () => previewChange([prefix.cidr], 'add', `${event ? 'record' : 'query'}:${prefix.ip}`) : null);
}

function windowsWarning() {
  return `${notice('所有网卡都会受影响，远程连接可能中断。Windows 没有自动回滚。', 'amber')}
    <label class="inline"><input type="checkbox" required>我正在本机操作，已准备好管理员终端</label>`;
}

function setup(ip = '') {
  modal('允许代理连接服务器', `<p>填写代理服务器的公网 IPv4 地址。请勿填写本机代理端口。演示可使用示例地址。</p>
    <label>代理服务器 IPv4<input name="ip" required value="${ip || '198.51.100.10'}" autocomplete="off"></label>
    ${gateway() ? notice('示例已准备好静态网关和代理配置，本次只演示规则启用。') : ''}`,
    '预览防护范围', data => {
      const prefix = parsePrefix(data.get('ip'));
      if (!prefix || data.get('ip').includes('/') || matchRule(prefix)) return error('请填写一个独立的服务器 IPv4 地址。');
      setupPlan(prefix);
    });
}

function setupPlan(prefix) {
  const win = windows();
  modal('核对防护范围', `${rows([['作用范围', scope()], ['代理服务器', prefix.ip], ['公网 IPv6', '阻断'],
    ['其他例外', win ? '本机回环、示例 DNS 192.168.50.1' : '本机回环、示例局域网与 DHCP']])}
    ${win ? windowsWarning() : notice('请在本地操作。新规则可能影响网络，试用期间未确认会自动回滚。', 'amber')}`,
    win ? '应用并核验' : '试用 10 分钟', () => {
      demo.entries = [prefix.cidr];
      if (win) {
        demo.entries.push('192.168.50.1/32');
        verified('已核验规则，请手动测试网络');
      } else {
        demo.state = 'trial';
        demo.deadline = Date.now() + 600000;
        demo.checked = Date.now();
        demo.probed = Date.now();
        navigate('home');
      }
    }, { back: `setup:${prefix.ip}` });
}

function rollback() {
  demo = example(demo.platform, 'new');
  navigate('home');
  toast('试用已回滚，尚未启用防护');
}

function keep() {
  modal('保留防护', `${notice('示例规则核验与连接检查均已通过。请确认常用应用可以正常联网。')}
    <p>确认后将停止自动回滚，并保留这套规则。</p>`, '确认保留', () => verified('已保留防护'));
}

const actions = {
  go: navigate,
  theme: () => { dark = !dark; renderTools(); $('[data-do=theme]').focus(); },
  close: () => dialog.close(),
  demo: selectDemo,
  recheck, pause, details: showDetails, network: networkDetails,
  authorize: () => verified('模拟授权成功，规则已核验'),
  resume: () => verified('已恢复防护，规则已核验'),
  setup, keep, rollback,
  add: editAddress, import: importNodes, geo: geoPreview, removeGeo,
  remove: cidr => previewChange([cidr], 'remove'),
  query: input => showQuery(input),
  record: input => showQuery(input, true),
};

document.addEventListener('click', event => {
  const control = event.target.closest('[data-do]');
  if (!control) return;
  const [key, arg] = control.dataset.do.split(':');
  actions[key](arg);
});

main.addEventListener('input', event => {
  if (event.target.id !== 'find') return;
  const filter = event.target.value.trim().toLowerCase();
  if (demo.page === 'list') $('#results').innerHTML = entries(filter);
  else {
    const matches = demo.events.filter(item => item.slice(0, 3).join(' ').toLowerCase().includes(filter));
    $('#results').innerHTML = matches.length ? recent(matches) : '<p class="empty">没有匹配的记录</p>';
  }
});

main.addEventListener('submit', event => {
  event.preventDefault();
  $('#invalid').textContent = '';
  showQuery(new FormData(event.target).get('ip').trim(), false, true);
});

render();
setInterval(updateCountdown, 1000);
