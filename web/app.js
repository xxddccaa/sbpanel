'use strict';

// ---------- tiny DOM helpers (never use innerHTML: node names come from subscriptions) ----------

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key === 'class') el.className = value;
    else if (key === 'text') el.textContent = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key in el && key !== 'list' && key !== 'type') el[key] = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const $ = (selector) => document.querySelector(selector);

function toast(message, isError) {
  let timer = null;
  const remove = () => {
    clearTimeout(timer);
    el.remove();
  };
  const el = h('div', {
    class: 'toast' + (isError ? ' error' : ''),
    role: isError ? 'alert' : 'status',
  },
  h('span', { class: 'toast-message', text: message }),
  isError ? h('button', {
    type: 'button',
    class: 'toast-close',
    text: '×',
    'aria-label': '关闭提示',
    title: '关闭',
    onclick: remove,
  }) : null);
  $('#toasts').append(el);
  timer = setTimeout(remove, isError ? 7000 : 2600);
}

function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(() => toast('已复制'), () => fallbackCopy(text));
  } else {
    fallbackCopy(text);
  }
}

function fallbackCopy(text) {
  const area = h('textarea', { value: text, readOnly: true });
  area.className = 'hidden-copy';
  document.body.append(area);
  area.select();
  try {
    document.execCommand('copy');
    toast('已复制');
  } catch {
    toast('复制失败，请手动选择复制', true);
  }
  area.remove();
}

function timeAgo(iso) {
  if (!iso) return '从未';
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return '刚刚';
  if (seconds < 3600) return Math.floor(seconds / 60) + ' 分钟前';
  if (seconds < 86400) return Math.floor(seconds / 3600) + ' 小时前';
  return Math.floor(seconds / 86400) + ' 天前';
}

function maskURL(raw) {
  try {
    const url = new URL(raw);
    const parts = url.pathname.split('/').filter(Boolean);
    const last = parts.length ? parts[parts.length - 1] : '';
    const path = parts.length > 1 ? '/…/' + last : url.pathname;
    return url.protocol + '//' + url.host + path + (url.search ? '?…' : '');
  } catch {
    return raw;
  }
}

// ---------- API ----------

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function api(method, path, body) {
  const options = { method, headers: { 'X-SBPanel': '1' }, credentials: 'same-origin' };
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch('/api' + path, options);
  } catch {
    throw new ApiError('连不上面板，请检查网络或 sbpanel 是否在运行', 0);
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) throw new ApiError((data && data.error) || response.statusText, response.status);
  return data;
}

// Runs an action with a spinner on the button, then refreshes the state. Polling does not
// re-render while an action is pending, so the spinner is not wiped out by a fresh button.
async function act(button, action, successMessage, options) {
  ui.pending++;
  ui.stateReqSeq++;
  const hadFocus = !!(button && document.activeElement === button);
  if (button) {
    button.disabled = true;
    button.classList.add('busy');
  }
  try {
    await action();
    if (successMessage) toast(successMessage);
    return true;
  } catch (error) {
    toast(error.message, true);
    return false;
  } finally {
    ui.pending--;
    if (button) {
      if (!(options && options.keepDisabled)) button.disabled = false;
      button.classList.remove('busy');
      const active = document.activeElement;
      if (
        hadFocus
        && !button.disabled
        && button.isConnected
        && (!active || active === document.body || active === document.documentElement)
      ) {
        // Restore focus lost when disabling the button so refresh(true) can preserve or fall back focus.
        button.focus({ preventScroll: true });
      }
    }
    await refresh(true);
  }
}

// ---------- state ----------

const LOG_BUFFER_LIMIT = 500;
const CONNECTION_RATE_MAX_GAP_MS = 15000;

const ui = {
  view: null,
  tab: readStored('sbpanel-tab', 'nodes'),
  nodeFilter: '',
  onlyAvailable: readStored('sbpanel-only-available', '') === '1',
  sortByDelay: readStored('sbpanel-sort-delay', '') === '1',
  showAdd: false,
  showAddLinks: false,
  subFormSeq: 0,
  linksFormSeq: 0,
  editing: null,
  logs: [],
  logSeq: 0,
  logEpoch: 0,
  logsInFlight: false,
  followLogs: true,
  connections: null,
  connectionsError: '',
  connectionsPrev: null,
  connectionsRate: { up: 0, down: 0 },
  connectionsInFlight: false,
  connectionsReqSeq: 0,
  connectionsPendingForce: false,
  stateReqSeq: 0,
  delayTesting: false,
  pending: 0,
  kernel: null,
  kernelPoll: null,
  panel: null,
  panelPoll: null,
  restarting: false,
};

function readStored(key, fallback) {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function store(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* private mode: ignore */
  }
}

async function refresh(force) {
  if (ui.pending > 0 && !force) return;
  const seq = ++ui.stateReqSeq;
  try {
    const view = await api('GET', '/state');
    // Discard stale responses superseded by a newer poll or write mutation.
    if (seq !== ui.stateReqSeq) return;
    view.subscriptions = (view.subscriptions || []).map((sub) => ({ ...sub, nodes: sub.nodes || [] }));
    view.favorites = Array.isArray(view.favorites) ? view.favorites : [];
    ui.view = view;
    if (ui.pending > 0 && !force) return;
    renderDynamic(force);
  } catch (error) {
    if (seq !== ui.stateReqSeq) return;
    if (!ui.restarting) setOffline(error.message);
  }
}

async function refreshLogs() {
  if (ui.tab !== 'logs' || ui.logsInFlight) return;
  ui.logsInFlight = true;
  try {
    const requestedSeq = ui.logSeq;
    let data = await api('GET', '/logs?since=' + requestedSeq);
    let nextSeq = typeof data.nextSeq === 'number' ? data.nextSeq : 0;
    let lines = Array.isArray(data.lines) ? data.lines : [];

    // Backend restarted and sequence reset: discard local buffer and reload from 0 if new lines exist.
    if (nextSeq < requestedSeq) {
      ui.logs = [];
      ui.logSeq = 0;
      ui.logEpoch++;
      if (nextSeq > 0) {
        data = await api('GET', '/logs?since=0');
        nextSeq = typeof data.nextSeq === 'number' ? data.nextSeq : 0;
        lines = Array.isArray(data.lines) ? data.lines : [];
      }
      ui.logs = lines.slice(-LOG_BUFFER_LIMIT);
      ui.logSeq = nextSeq;
    } else {
      const gapped = (nextSeq - requestedSeq) > lines.length;
      if (gapped) {
        ui.logs = lines.slice(-LOG_BUFFER_LIMIT);
        ui.logEpoch++;
      } else if (lines.length > 0) {
        ui.logs.push(...lines);
        if (ui.logs.length > LOG_BUFFER_LIMIT) {
          ui.logs = ui.logs.slice(-LOG_BUFFER_LIMIT);
        }
      }
      ui.logSeq = nextSeq;
    }
    renderLogs();
  } catch (error) {
    if (!ui.restarting && error && error.status === 0) setOffline(error.message);
  } finally {
    ui.logsInFlight = false;
  }
}

async function refreshConnections(force) {
  if (ui.tab !== 'connections') return;
  if (ui.pending > 0 && !force) return;
  if (ui.connectionsInFlight) {
    if (force) ui.connectionsPendingForce = true;
    return;
  }
  ui.connectionsInFlight = true;
  const seq = ++ui.connectionsReqSeq;
  try {
    const data = await api('GET', '/connections');
    // Discard stale responses superseded by a newer poll or disconnect mutation.
    if (seq !== ui.connectionsReqSeq) return;
    const now = Date.now();
    const snap = {
      running: !!(data && data.running),
      downloadTotal: Number(data && data.downloadTotal) || 0,
      uploadTotal: Number(data && data.uploadTotal) || 0,
      connections: Array.isArray(data && data.connections) ? data.connections : [],
    };
    if (!snap.running) {
      ui.connectionsPrev = null;
      ui.connectionsRate = { up: 0, down: 0 };
    } else {
      const prev = ui.connectionsPrev;
      if (prev && now > prev.at && (now - prev.at) <= CONNECTION_RATE_MAX_GAP_MS) {
        const elapsedSec = (now - prev.at) / 1000;
        const deltaUp = snap.uploadTotal - prev.uploadTotal;
        const deltaDown = snap.downloadTotal - prev.downloadTotal;
        // Clamp negative deltas when sing-box restarts and resets cumulative counters.
        ui.connectionsRate = {
          up: deltaUp > 0 ? deltaUp / elapsedSec : 0,
          down: deltaDown > 0 ? deltaDown / elapsedSec : 0,
        };
      } else {
        ui.connectionsRate = { up: 0, down: 0 };
      }
      ui.connectionsPrev = {
        uploadTotal: snap.uploadTotal,
        downloadTotal: snap.downloadTotal,
        at: now,
      };
    }
    ui.connections = snap;
    ui.connectionsError = '';
    if (ui.tab === 'connections' && (ui.pending === 0 || force)) renderConnections();
  } catch (error) {
    if (seq !== ui.connectionsReqSeq) return;
    if (error && error.status === 0) {
      if (!ui.restarting) setOffline(error.message);
    } else {
      ui.connectionsError = (error && error.message) || '读取连接失败';
    }
    if (ui.tab === 'connections' && (ui.pending === 0 || force)) renderConnections();
  } finally {
    ui.connectionsInFlight = false;
    if (ui.connectionsPendingForce) {
      ui.connectionsPendingForce = false;
      if (ui.tab === 'connections') refreshConnections(true);
    }
  }
}

function setOffline(message) {
  const banner = $('#offline');
  if (banner) {
    banner.textContent = message;
    banner.classList.remove('hidden');
  }
}

// ---------- helpers on the view ----------

function allNodes(view) {
  return view.subscriptions.flatMap((sub) => sub.nodes.map((node) => ({ ...node, subName: sub.name })));
}

function findNode(view, ref) {
  if (!ref) return null;
  return allNodes(view).find((node) => !node.helper && node.subId === ref.subId && node.tag === ref.tag) || null;
}

function sameRef(a, b) {
  return !!a && !!b && a.subId === b.subId && a.tag === b.tag;
}

function remoteSubCount(view) {
  return view ? view.subscriptions.filter((sub) => sub.kind !== 'manual').length : 0;
}

function stripHostBrackets(host) {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function formatHostPort(host, port) {
  const bare = stripHostBrackets(host);
  return (bare.includes(':') ? '[' + bare + ']' : bare) + ':' + port;
}

function normalizeHostPort(hostPort) {
  const lastColon = hostPort.lastIndexOf(':');
  if (lastColon <= 0) return hostPort;
  return formatHostPort(hostPort.slice(0, lastColon), hostPort.slice(lastColon + 1));
}

function isLoopbackHost(host) {
  const bare = stripHostBrackets(host).toLowerCase();
  return bare === '127.0.0.1' || bare === 'localhost' || bare === '::1' || bare.endsWith('.localhost');
}

function hasSelectionIn(container) {
  const sel = window.getSelection && window.getSelection();
  if (!sel || sel.isCollapsed || sel.rangeCount === 0 || !sel.toString()) return false;
  for (let i = 0; i < sel.rangeCount; i++) {
    const range = sel.getRangeAt(i);
    if (typeof range.intersectsNode === 'function') {
      if (range.intersectsNode(container)) return true;
    } else if (container.contains(range.commonAncestorContainer)) {
      return true;
    }
  }
  return false;
}

function delayBadge(node) {
  if (node.delay === undefined || node.delay === null) return null;
  if (node.delay <= 0) return h('span', { class: 'badge bad', text: '超时' });
  const level = node.delay < 300 ? 'good' : node.delay < 800 ? 'warn' : 'bad';
  return h('span', { class: 'badge ' + level, text: node.delay + ' ms' });
}

// ---------- rendering ----------

function render() {
  const app = $('#app');
  app.replaceChildren();
  app.append(
    renderHeader(),
    h('div', { id: 'offline', class: 'notice hidden', role: 'alert' }),
    h('div', { id: 'config-error', class: 'notice hidden', role: 'alert' }),
    h('div', { id: 'status' }),
    renderTabs(),
    h('div', { id: 'tab-body', role: 'tabpanel', 'aria-labelledby': 'tab-' + ui.tab }),
  );
  renderTabBody();
  renderDynamic();
}

function renderHeader() {
  return h('header', { class: 'header' },
    h('div', { class: 'brand' }, h('div', { class: 'logo', text: 'S', 'aria-hidden': 'true' }), h('h1', { text: 'sbpanel' })),
    h('div', { id: 'core-pill' }),
  );
}

const UPDATE_VIA_LABELS = {
  auto: '优先走代理，不通再直连',
  proxy: '只走代理',
  direct: '只直连',
};

const TABS = [
  ['nodes', '节点'],
  ['connections', '连接'],
  ['subs', '订阅'],
  ['logs', '日志'],
  ['settings', '设置'],
];

function switchTab(id, focusTab) {
  ui.tab = id;
  store('sbpanel-tab', id);
  ui.showAdd = false;
  ui.showAddLinks = false;
  ui.editing = null;
  if (id === 'connections') {
    ui.connectionsPrev = null;
    ui.connectionsRate = { up: 0, down: 0 };
  }
  render();
  if (focusTab) {
    const activeTab = $('#tab-' + id);
    if (activeTab) activeTab.focus();
  }
  if (id === 'logs') refreshLogs();
  if (id === 'connections') refreshConnections(true);
}

function renderTabs() {
  return h('div', { class: 'tabs', role: 'tablist', 'aria-label': '面板导航' }, TABS.map(([id, label], index) => {
    const active = ui.tab === id;
    return h('button', {
      type: 'button',
      id: 'tab-' + id,
      class: 'tab' + (active ? ' active' : ''),
      role: 'tab',
      'aria-selected': active ? 'true' : 'false',
      'aria-controls': 'tab-body',
      tabIndex: active ? 0 : -1,
      text: label,
      onclick: () => switchTab(id, false),
      onkeydown: (event) => {
        let next = -1;
        if (event.key === 'ArrowRight') next = (index + 1) % TABS.length;
        else if (event.key === 'ArrowLeft') next = (index - 1 + TABS.length) % TABS.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = TABS.length - 1;
        if (next < 0) return;
        event.preventDefault();
        switchTab(TABS[next][0], true);
      },
    });
  }));
}

function corePillSignature(view) {
  return JSON.stringify([view.core.running, view.coreEnabled, !!view.configError, hasNodes(view)]);
}

function statusSignature(view) {
  const selectedNode = findNode(view, view.selected);
  const pickedNode = findNode(view, view.autoPick);
  return JSON.stringify([
    view.subscriptions.length > 0,
    view.core.running,
    hasNodes(view),
    view.selected,
    selectedNode ? [selectedNode.tag, selectedNode.subName, selectedNode.type] : null,
    pickedNode ? pickedNode.tag : null,
    view.proxyUrl,
    view.settings.listenAddr,
    view.settings.listenPort,
    view.settings.proxyUser,
    !!view.settings.proxyPass,
  ]);
}

// Parts that change on every poll. Forms are rendered separately so typing is not interrupted.
function renderDynamic(force) {
  const view = ui.view;
  if (!view || !$('#status')) return;
  $('#offline').classList.add('hidden');

  const configError = $('#config-error');
  configError.textContent = view.configError ? '出错了：' + view.configError : '';
  configError.classList.toggle('hidden', !view.configError);

  const pillEl = $('#core-pill');
  const pillSig = corePillSignature(view);
  if (pillEl._renderedSig !== pillSig) {
    pillEl._renderedSig = pillSig;
    pillEl.replaceChildren(corePill(view));
  }

  const statusEl = $('#status');
  const statusSig = statusSignature(view);
  if (statusEl._renderedSig !== statusSig) {
    statusEl._renderedSig = statusSig;
    statusEl.replaceChildren(renderStatus(view));
  }

  if (ui.tab === 'nodes') updateNodesView();
  if (ui.tab === 'subs') {
    const updateAll = $('#sub-update-all');
    if (updateAll) updateAll.classList.toggle('hidden', remoteSubCount(view) <= 1);
    const list = $('#sub-list');
    if (!list) renderTabBody();
    else if (!ui.editing) updateSubList(list, view, force);
  }
  if (ui.tab === 'settings') {
    if (!$('#settings-form')) renderTabBody();
    else updateRuleSetStatus(view);
  }
}

function corePill(view) {
  if (view.core.running) return h('span', { class: 'pill good', text: 'sing-box 运行中' });
  if (view.coreEnabled && view.configError) return h('span', { class: 'pill bad', text: 'sing-box 启动失败' });
  if (view.coreEnabled && hasNodes(view)) return h('span', { class: 'pill warn', text: 'sing-box 正在重启' });
  return h('span', { class: 'pill', text: 'sing-box 已停止' });
}

function hasNodes(view) {
  return allNodes(view).some((node) => !node.helper);
}

function renderStatus(view) {
  if (view.subscriptions.length === 0) {
    return h('div', { class: 'card empty' },
      h('h2', { text: '还没有订阅' }),
      h('p', { text: '把订阅地址加进来，sbpanel 会下载节点、生成 sing-box 配置并启动代理。只有单条节点链接（vless://、hy2:// 等）也可以直接粘贴添加。' }),
      h('div', { class: 'row' },
        h('button', { class: 'primary', text: '添加订阅', onclick: () => openAddSubscription() }),
        h('button', { text: '添加节点链接', onclick: () => openAddLinks() }),
      ),
    );
  }

  const running = view.core.running;
  let title;
  let subtitle;
  if (!view.selected) {
    const picked = findNode(view, view.autoPick);
    title = '自动选择';
    subtitle = running ? (picked ? '当前用的是：' + picked.tag : '正在测速挑选…') : '启动后自动挑延迟最低的节点';
  } else {
    const node = findNode(view, view.selected);
    title = node ? node.tag : view.selected.tag;
    subtitle = node ? node.subName + ' · ' + node.type : '这个节点已经不在订阅里了';
  }

  const actions = running
    ? [
        h('button', { text: '重启', onclick: (event) => act(event.currentTarget, () => api('POST', '/core/restart'), '已重启') }),
        h('button', { class: 'danger', text: '停止', onclick: (event) => act(event.currentTarget, () => api('POST', '/core/stop'), '已停止') }),
      ]
    : [h('button', { class: 'primary', text: '启动代理', disabled: !hasNodes(view),
        onclick: (event) => act(event.currentTarget, () => api('POST', '/core/start'), '已启动') })];

  const localHostPort = normalizeHostPort(view.proxyUrl.replace(/^http:\/\//, ''));
  // When the proxy listens on every interface, other machines reach it by the address
  // they already use for this panel.
  const listensAll = view.settings.listenAddr === '0.0.0.0' || view.settings.listenAddr === '::';
  const lan = listensAll && !!location.hostname && !isLoopbackHost(location.hostname);
  const hostPort = lan ? formatHostPort(location.hostname, view.settings.listenPort) : localHostPort;
  const hasAuth = !!(view.settings.proxyUser || view.settings.proxyPass);
  // Keep passwords out of copyable shell commands; users substitute the placeholder themselves.
  const authUser = view.settings.proxyUser
    ? encodeURIComponent(view.settings.proxyUser).replace(/'/g, '%27')
    : '<用户名>';
  const authPrefix = hasAuth ? authUser + ':<密码>@' : '';
  const httpProxy = 'http://' + authPrefix + hostPort;
  const socksProxy = 'socks5h://' + authPrefix + hostPort;
  // Quote values when IPv6 brackets or auth placeholders could be expanded by bash/zsh.
  const quoteArg = (value) => (hasAuth || value.includes('[') ? "'" + value + "'" : value);
  const exportLine = 'export http_proxy=' + quoteArg(httpProxy)
    + ' https_proxy=' + quoteArg(httpProxy)
    + ' all_proxy=' + quoteArg(socksProxy);
  const baseProxyLabel = lan
    ? '代理地址（局域网设备用这个；本机也可以用 ' + localHostPort + '）'
    : '代理地址（HTTP 和 SOCKS5 都行）';
  const proxyLabel = hasAuth ? baseProxyLabel + ' · 已启用代理认证，使用命令前请替换 <密码>' : baseProxyLabel;

  return h('div', { class: 'card status-card' },
    h('div', { class: 'status-main' },
      h('span', { class: 'muted small', text: running ? '当前节点' : '已选节点（未运行）' }),
      h('span', { class: 'status-node', text: title }),
      h('span', { class: 'muted small break', text: subtitle }),
    ),
    h('div', { class: 'status-actions' }, actions),
    h('div', { class: 'proxy-line' },
      h('span', { class: 'muted small', text: proxyLabel }),
      h('span', { class: 'mono grow proxy-address', text: hostPort }),
      h('button', { type: 'button', class: 'small', text: '复制地址', onclick: () => copyText(hostPort) }),
      h('button', { type: 'button', class: 'small', text: '复制终端命令', title: exportLine, onclick: () => copyText(exportLine) }),
    ),
  );
}

function renderTabBody() {
  const body = $('#tab-body');
  if (ui.tab === 'nodes') body.replaceChildren(renderNodesTab());
  if (ui.tab === 'connections') body.replaceChildren(renderConnectionsTab());
  if (ui.tab === 'subs') body.replaceChildren(renderSubscriptions());
  if (ui.tab === 'logs') body.replaceChildren(renderLogsTab());
  if (ui.tab === 'settings') body.replaceChildren(renderSettings());
}

// ---------- nodes tab ----------

function nodeDelayRank(node) {
  if (node.disabled) return 3;
  if (typeof node.delay === 'number' && node.delay > 0) return 0;
  if (node.delay === undefined || node.delay === null) return 1;
  return 2;
}

function isNodeAvailable(node) {
  if (node.disabled) return false;
  if (typeof node.delay === 'number' && node.delay <= 0) return false;
  return true;
}

function isNodeFavorite(view, node) {
  if (node.favorite) return true;
  return Array.isArray(view.favorites) && view.favorites.some((ref) => sameRef(ref, node));
}

function sortNodes(nodes) {
  if (!ui.sortByDelay) return nodes;
  return [...nodes].sort((a, b) => {
    const rankDiff = nodeDelayRank(a) - nodeDelayRank(b);
    if (rankDiff !== 0) return rankDiff;
    if (nodeDelayRank(a) === 0) return a.delay - b.delay;
    return 0;
  });
}

function filterNodeByQuery(node, subName, tokens) {
  if (tokens.length === 0) return true;
  const haystack = [node.tag, node.type, node.server, subName].filter(Boolean).join(' ').toLowerCase();
  return tokens.every((token) => haystack.includes(token));
}

function nodesSignature(view) {
  return JSON.stringify({
    filter: ui.nodeFilter.trim().toLowerCase(),
    onlyAvailable: ui.onlyAvailable,
    sort: ui.sortByDelay,
    running: view.core.running,
    selected: view.selected,
    current: view.current,
    autoPick: view.autoPick,
    favorites: view.favorites || [],
    subs: view.subscriptions.map((sub) => [
      sub.id,
      sub.name,
      sub.lastError || '',
      sub.nodes
        .filter((node) => !node.helper)
        .map((node) => [
          node.subId,
          node.tag,
          node.type,
          node.server || '',
          node.port || 0,
          !!node.favorite,
          node.disabled || '',
          node.delay ?? null,
        ]),
    ]),
  });
}

// Mounts search/sort controls once so 3s polls and filtering never disturb input focus or IME composition.
function renderNodesTab() {
  const search = h('input', {
    id: 'node-search',
    type: 'search',
    class: 'node-search-input',
    value: ui.nodeFilter,
    placeholder: '搜索节点名、协议、服务器或订阅…',
    'aria-label': '搜索节点',
    oninput: (event) => {
      ui.nodeFilter = event.currentTarget.value;
      updateNodesView();
    },
  });
  const onlyAvailableButton = h('button', {
    id: 'node-only-available',
    type: 'button',
    class: 'small filter-toggle' + (ui.onlyAvailable ? ' active' : ''),
    'aria-pressed': ui.onlyAvailable ? 'true' : 'false',
    text: '仅看可用',
    onclick: () => {
      ui.onlyAvailable = !ui.onlyAvailable;
      store('sbpanel-only-available', ui.onlyAvailable ? '1' : '');
      updateNodesView();
    },
  });
  const sortToggle = h('input', {
    id: 'node-sort-delay',
    type: 'checkbox',
    checked: ui.sortByDelay,
    onchange: (event) => {
      ui.sortByDelay = event.currentTarget.checked;
      store('sbpanel-sort-delay', ui.sortByDelay ? '1' : '');
      updateNodesView();
    },
  });
  const fastestButton = h('button', {
    id: 'node-select-fastest',
    type: 'button',
    text: '测速并选最快',
    onclick: (event) => testAndSelectFastest(event.currentTarget),
  });
  const testButton = h('button', {
    id: 'node-delay-test',
    type: 'button',
    text: '全部测速',
    onclick: (event) => testAllDelays(event.currentTarget),
  });
  const toolbar = h('div', { id: 'nodes-toolbar', class: 'card nodes-toolbar hidden' },
    h('div', { class: 'spread' },
      h('h2', { text: '选择节点' }),
      h('div', { class: 'row' }, fastestButton, testButton),
    ),
    h('div', { class: 'node-controls' },
      search,
      onlyAvailableButton,
      h('label', { class: 'check node-sort' }, sortToggle, '按延迟排序'),
    ),
  );
  return h('div', { id: 'nodes-panel' }, toolbar, h('div', { id: 'nodes-content' }));
}

function syncDelayTestButtons(running) {
  const disabled = !running || ui.delayTesting;
  const title = !running ? '先启动代理才能测速' : (ui.delayTesting ? '正在测速，请稍候' : '');
  for (const id of ['node-delay-test', 'node-select-fastest']) {
    const button = $('#' + id);
    if (!button) continue;
    button.disabled = disabled;
    button.title = title;
  }
}

function updateNodesView() {
  const view = ui.view;
  const toolbar = $('#nodes-toolbar');
  const content = $('#nodes-content');
  if (!view || !toolbar || !content) return;

  if (view.subscriptions.length === 0) {
    toolbar.classList.add('hidden');
    if (content._renderedSig !== '__empty__') {
      content._renderedSig = '__empty__';
      content.replaceChildren();
    }
    return;
  }

  toolbar.classList.remove('hidden');
  const running = view.core.running;
  syncDelayTestButtons(running);
  const onlyAvailableButton = $('#node-only-available');
  if (onlyAvailableButton) {
    onlyAvailableButton.classList.toggle('active', ui.onlyAvailable);
    onlyAvailableButton.setAttribute('aria-pressed', ui.onlyAvailable ? 'true' : 'false');
  }

  const sig = nodesSignature(view);
  if (content._renderedSig === sig) return;

  const active = document.activeElement;
  const focusedNode = active && content.contains(active) && active.hasAttribute('data-node-key')
    ? {
        key: active.getAttribute('data-node-key'),
        action: active.getAttribute('data-action') || '',
        scope: active.getAttribute('data-node-scope') || '',
      }
    : null;

  content._renderedSig = sig;
  content.replaceChildren(...renderNodesContent(view));

  if (focusedNode) {
    // Compare attributes directly instead of interpolating node tags into a CSS selector.
    let matched = null;
    let fallback = null;
    for (const button of content.querySelectorAll('button[data-node-key]')) {
      if (button.disabled) continue;
      if (
        button.getAttribute('data-node-key') === focusedNode.key
        && (button.getAttribute('data-action') || '') === focusedNode.action
      ) {
        if ((button.getAttribute('data-node-scope') || '') === focusedNode.scope) {
          matched = button;
          break;
        }
        if (!fallback) fallback = button;
      }
    }
    const target = matched || fallback;
    if (target) target.focus({ preventScroll: true });
  }
}

function renderNodesContent(view) {
  const query = ui.nodeFilter.trim().toLowerCase();
  const tokens = query ? query.split(/\s+/) : [];
  const filtered = tokens.length > 0 || ui.onlyAvailable;
  const items = [];

  const showAuto = !query || tokens.every((token) => '自动选择 auto urltest'.includes(token));
  if (showAuto) {
    const autoSelected = !view.selected;
    const autoNode = h('button', {
      type: 'button',
      class: 'node' + (autoSelected ? ' selected' : ''),
      'aria-pressed': autoSelected ? 'true' : 'false',
      'data-node-key': '__auto__',
      'data-action': 'select',
      'data-node-scope': 'auto',
      onclick: (event) => select(event.currentTarget, null),
    },
    h('span', { class: 'radio', 'aria-hidden': 'true' }),
    h('span', { class: 'grow' },
      h('div', { class: 'node-name', text: '自动选择' }),
      h('div', { class: 'node-meta', text: '每 10 分钟测速一次，自动用延迟最低的节点' })),
    );
    items.push(h('div', { class: 'card' }, h('div', { class: 'node-list' }, autoNode)));
  }

  const selectableByKey = new Map();
  for (const sub of view.subscriptions) {
    for (const node of sub.nodes) {
      if (node.helper) continue;
      selectableByKey.set(sub.id + '\0' + node.tag, { ...node, subName: sub.name });
    }
  }
  const favoriteNodes = [];
  const seenFavorites = new Set();
  for (const ref of (view.favorites || [])) {
    const key = ref.subId + '\0' + ref.tag;
    if (seenFavorites.has(key)) continue;
    const node = selectableByKey.get(key);
    if (node) {
      seenFavorites.add(key);
      favoriteNodes.push(node);
    }
  }
  for (const [key, node] of selectableByKey) {
    if (node.favorite && !seenFavorites.has(key)) {
      seenFavorites.add(key);
      favoriteNodes.push(node);
    }
  }

  if (favoriteNodes.length > 0) {
    let visibleFavs = favoriteNodes;
    if (ui.onlyAvailable) visibleFavs = visibleFavs.filter(isNodeAvailable);
    if (tokens.length > 0) visibleFavs = visibleFavs.filter((node) => filterNodeByQuery(node, node.subName, tokens));
    visibleFavs = sortNodes(visibleFavs);
    if (visibleFavs.length > 0) {
      const favCount = filtered
        ? '显示 ' + visibleFavs.length + ' / ' + favoriteNodes.length + ' 个收藏'
        : favoriteNodes.length + ' 个收藏';
      items.push(h('div', { class: 'card fav-card' },
        h('div', { class: 'group-head' },
          h('h2', { text: '★ 收藏节点' }),
          h('span', { class: 'muted small', text: favCount })),
        h('div', { class: 'node-list' }, visibleFavs.map((node) => renderNode(view, node, true))),
      ));
    }
  }

  let matchedTotal = 0;
  for (const sub of view.subscriptions) {
    const selectable = sub.nodes.filter((node) => !node.helper);
    let visible = selectable;
    if (ui.onlyAvailable) {
      visible = visible.filter(isNodeAvailable);
    }
    if (tokens.length > 0) {
      visible = visible.filter((node) => filterNodeByQuery(node, sub.name, tokens));
    }
    if (filtered && visible.length === 0) continue;
    matchedTotal += visible.length;
    visible = sortNodes(visible);

    const disabledCount = selectable.filter((node) => node.disabled).length;
    let countText;
    if (tokens.length > 0) {
      countText = '匹配 ' + visible.length + ' / ' + selectable.length + ' 个节点';
    } else if (ui.onlyAvailable) {
      countText = '可用 ' + visible.length + ' / ' + selectable.length + ' 个节点';
    } else {
      countText = selectable.length + ' 个节点' + (disabledCount ? '，' + disabledCount + ' 个不可用' : '');
    }
    items.push(h('div', { class: 'card' },
      h('div', { class: 'group-head' },
        h('h2', { text: sub.name }),
        h('span', { class: 'muted small', text: countText })),
      visible.length === 0
        ? h('p', { class: 'muted small', text: sub.lastError ? '更新失败，到“订阅”页查看原因' : '这个订阅还没有节点' })
        : h('div', { class: 'node-list' }, visible.map((node) => renderNode(view, node, false))),
    ));
  }

  if ((ui.onlyAvailable && matchedTotal === 0) || (tokens.length > 0 && matchedTotal === 0 && !showAuto)) {
    let emptyText;
    let resetText;
    if (tokens.length > 0 && ui.onlyAvailable) {
      emptyText = '没有匹配“' + ui.nodeFilter.trim() + '”的可用节点';
      resetText = '重置筛选';
    } else if (ui.onlyAvailable) {
      emptyText = '当前没有可用节点（已隐藏不可用或测速超时的节点）';
      resetText = '显示全部节点';
    } else {
      emptyText = '没有匹配“' + ui.nodeFilter.trim() + '”的节点';
      resetText = '清除搜索';
    }
    items.push(h('div', { class: 'card empty' },
      h('p', { text: emptyText }),
      h('button', {
        type: 'button',
        text: resetText,
        onclick: () => {
          if (tokens.length > 0) {
            ui.nodeFilter = '';
            const input = $('#node-search');
            if (input) input.value = '';
          }
          if (ui.onlyAvailable) {
            ui.onlyAvailable = false;
            store('sbpanel-only-available', '');
          }
          updateNodesView();
          const input = $('#node-search');
          if (tokens.length > 0 && input) input.focus();
        },
      }),
    ));
  }

  return items;
}

function renderNode(view, node, showSubName) {
  const selected = sameRef(view.selected, node);
  const inUse = view.core.running && (sameRef(view.current, node) || (!view.selected && sameRef(view.autoPick, node)));
  const favorite = isNodeFavorite(view, node);
  const nodeKey = node.subId + '\0' + node.tag;
  const nodeScope = showSubName ? 'fav' : 'sub';
  const meta = [
    showSubName && node.subName ? node.subName : null,
    node.type ? node.type.toUpperCase() : null,
    node.server ? node.server + (node.port ? ':' + node.port : '') : null,
  ].filter(Boolean).join(' · ');

  const selectButton = h('button', {
    type: 'button',
    class: 'node' + (selected ? ' selected' : ''),
    'aria-pressed': selected ? 'true' : 'false',
    'data-node-key': nodeKey,
    'data-action': 'select',
    'data-node-scope': nodeScope,
    disabled: !!node.disabled,
    title: node.disabled || '',
    onclick: (event) => select(event.currentTarget, { subId: node.subId, tag: node.tag }),
  },
  h('span', { class: 'radio', 'aria-hidden': 'true' }),
  h('span', { class: 'grow' },
    h('div', { class: 'node-name', text: node.tag }),
    h('div', { class: 'node-meta', text: node.disabled ? '不可用：' + node.disabled : meta })),
  inUse && !selected ? h('span', { class: 'badge accent', text: '自动选中' }) : null,
  delayBadge(node),
  );

  const favButton = h('button', {
    type: 'button',
    class: 'node-fav' + (favorite ? ' active' : ''),
    'aria-pressed': favorite ? 'true' : 'false',
    'aria-label': (favorite ? '取消收藏节点 ' : '收藏节点 ') + node.tag,
    'data-node-key': nodeKey,
    'data-action': 'favorite',
    'data-node-scope': nodeScope,
    title: favorite ? '取消收藏' : '收藏置顶',
    text: favorite ? '★' : '☆',
    onclick: (event) => {
      event.stopPropagation();
      toggleFavorite(event.currentTarget, node, !favorite);
    },
  });

  // Keep favorite as a sibling of button.node so interactive buttons are never nested.
  return h('div', { class: 'node-row' }, selectButton, favButton);
}

function select(button, ref) {
  act(button, () => api('POST', '/select', ref || {}), null);
}

async function toggleFavorite(button, node, nextFavorite) {
  await act(button, async () => {
    const latest = await api('POST', '/favorites', {
      subId: node.subId,
      tag: node.tag,
      favorite: nextFavorite,
    });
    if (latest && Array.isArray(latest.subscriptions)) {
      latest.subscriptions = latest.subscriptions.map((sub) => ({ ...sub, nodes: sub.nodes || [] }));
      latest.favorites = Array.isArray(latest.favorites) ? latest.favorites : [];
      ui.view = latest;
    }
  }, nextFavorite ? '已收藏 ' + node.tag : '已取消收藏 ' + node.tag);
}

async function runDelayTestAction(button, action, successMessage) {
  if (ui.delayTesting) return false;
  ui.delayTesting = true;
  syncDelayTestButtons(!!(ui.view && ui.view.core.running));
  try {
    return await act(button, action, successMessage, { keepDisabled: true });
  } finally {
    ui.delayTesting = false;
    syncDelayTestButtons(!!(ui.view && ui.view.core.running));
  }
}

async function testAllDelays(button) {
  await runDelayTestAction(button, () => api('POST', '/delay-test'), '测速完成');
}

async function testAndSelectFastest(button) {
  let picked = null;
  const ok = await runDelayTestAction(button, async () => {
    await api('POST', '/delay-test');
    const latest = await api('GET', '/state');
    latest.subscriptions = (latest.subscriptions || []).map((sub) => ({ ...sub, nodes: sub.nodes || [] }));
    latest.favorites = Array.isArray(latest.favorites) ? latest.favorites : [];
    const candidates = allNodes(latest).filter((node) => (
      !node.helper && !node.disabled && typeof node.delay === 'number' && node.delay > 0
    ));
    if (candidates.length === 0) return;
    let best = candidates[0];
    for (let i = 1; i < candidates.length; i++) {
      if (candidates[i].delay < best.delay) best = candidates[i];
    }
    await api('POST', '/select', { subId: best.subId, tag: best.tag });
    picked = best;
  }, null);
  if (!ok) return;
  if (picked) {
    toast('已切换到最快节点：' + picked.tag + '（' + picked.delay + ' ms）');
  } else {
    toast('测速完成，但没有可用节点（全部超时或不可用），未切换节点', true);
  }
}

// ---------- subscriptions tab ----------

function openAddSubscription() {
  ui.tab = 'subs';
  store('sbpanel-tab', 'subs');
  ui.showAdd = true;
  ui.showAddLinks = false;
  ui.editing = null;
  render();
  const input = $('#sub-url');
  if (input) input.focus();
}

function openAddLinks() {
  ui.tab = 'subs';
  store('sbpanel-tab', 'subs');
  ui.showAdd = false;
  ui.showAddLinks = true;
  ui.editing = null;
  render();
  const input = $('#link-text');
  if (input) input.focus();
}

function normalizeExcludeKeywords(list) {
  if (!Array.isArray(list)) return [];
  const cleaned = [];
  const seen = new Set();
  for (const item of list) {
    const keyword = String(item == null ? '' : item).trim();
    if (!keyword) continue;
    const lower = keyword.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);
    cleaned.push(keyword);
  }
  return cleaned;
}

function parseExcludeKeywords(raw) {
  return normalizeExcludeKeywords(String(raw || '').split(/[\r\n,，]+/));
}

function sameStringArray(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function formatUserInfo(info) {
  if (!info || typeof info !== 'object') return null;
  const upload = Math.max(0, Number(info.upload) || 0);
  const download = Math.max(0, Number(info.download) || 0);
  const total = Math.max(0, Number(info.total) || 0);
  const expire = Number(info.expire) || 0;
  const used = upload + download;

  let trafficText = '';
  if (total > 0) trafficText = '已用 ' + formatBytes(used) + ' / ' + formatBytes(total);
  else if (used > 0) trafficText = '已用 ' + formatBytes(used);

  let expireText = '';
  let expired = false;
  if (expire > 0 && Number.isFinite(expire)) {
    const expireMs = expire * 1000;
    const date = new Date(expireMs);
    if (Number.isFinite(date.getTime())) {
      const year = date.getFullYear();
      const month = String(date.getMonth() + 1).padStart(2, '0');
      const day = String(date.getDate()).padStart(2, '0');
      expired = expireMs <= Date.now();
      expireText = (expired ? '已到期 ' : '到期 ') + year + '-' + month + '-' + day;
    }
  }

  if (!trafficText && !expireText) return null;
  return {
    trafficText,
    expireText,
    expired,
    text: [trafficText, expireText].filter(Boolean).join(' · '),
  };
}

function renderSubUserInfo(info) {
  const meta = formatUserInfo(info);
  if (!meta) return null;
  const children = [];
  if (meta.trafficText) children.push(h('span', { text: meta.trafficText }));
  if (meta.trafficText && meta.expireText) children.push(h('span', { 'aria-hidden': 'true', text: '·' }));
  if (meta.expireText) {
    children.push(h('span', {
      class: meta.expired ? 'sub-userinfo-expired' : '',
      text: meta.expireText,
    }));
  }
  return h('div', { class: 'sub-userinfo small muted' }, ...children);
}

function subscriptionsSignature(view) {
  return JSON.stringify((view.subscriptions || []).map((sub) => {
    const selectable = sub.nodes.filter((node) => !node.helper);
    if (sub.kind === 'manual') {
      return [
        sub.id,
        sub.name,
        sub.kind,
        selectable.map((node) => [node.tag, node.type, node.server || '', node.port || 0]),
      ];
    }
    const userInfo = formatUserInfo(sub.userInfo);
    return [
      sub.id,
      sub.name,
      sub.kind || '',
      sub.url || '',
      sub.intervalHours || 0,
      sub.updateVia || 'auto',
      sub.updatedVia || '',
      timeAgo(sub.updatedAt),
      !!sub.updating,
      sub.lastError || '',
      userInfo ? [userInfo.text, userInfo.expired] : null,
      Array.isArray(sub.excludeKeywords) ? sub.excludeKeywords : [],
      selectable.length,
    ];
  }));
}

function updateSubList(list, view, force) {
  const sig = subscriptionsSignature(view);
  if (list._renderedSig === sig) return;
  // Defer polling redraws while text is selected or focus lives inside the list.
  if (hasSelectionIn(list)) return;
  const active = document.activeElement;
  const focusInside = !!(active && list.contains(active));
  if (!force && focusInside) return;

  let focusKey = null;
  if (focusInside && active.hasAttribute('data-sub-id') && active.hasAttribute('data-action')) {
    focusKey = {
      subId: active.getAttribute('data-sub-id'),
      action: active.getAttribute('data-action'),
      nodeKey: active.getAttribute('data-node-key') || '',
    };
  }

  list._renderedSig = sig;
  list.replaceChildren(...renderSubList(view));

  if (focusKey) {
    for (const button of list.querySelectorAll('button[data-sub-id][data-action]')) {
      if (button.disabled) continue;
      if (
        button.getAttribute('data-sub-id') === focusKey.subId
        && button.getAttribute('data-action') === focusKey.action
        && (button.getAttribute('data-node-key') || '') === focusKey.nodeKey
      ) {
        button.focus({ preventScroll: true });
        break;
      }
    }
  }
}

function renderSubscriptions() {
  const view = ui.view;
  const header = h('div', { class: 'spread card-title' },
    h('h2', { text: '订阅' }),
    h('div', { class: 'row' },
      h('button', {
        id: 'sub-update-all',
        type: 'button',
        class: remoteSubCount(view) > 1 ? '' : 'hidden',
        text: '全部更新',
        onclick: (event) => act(event.currentTarget, () => api('POST', '/subscriptions/update-all'), '全部更新完成'),
      }),
      h('button', { type: 'button', text: '添加节点链接', onclick: () => {
        ui.showAddLinks = true;
        ui.showAdd = false;
        ui.editing = null;
        renderTabBody();
        $('#link-text').focus();
      } }),
      h('button', { class: 'primary', text: '添加订阅', onclick: () => {
        ui.showAdd = true;
        ui.showAddLinks = false;
        ui.editing = null;
        renderTabBody();
        $('#sub-url').focus();
      } }),
    ),
  );
  const subList = h('div', { id: 'sub-list' }, view ? renderSubList(view) : []);
  if (view) subList._renderedSig = subscriptionsSignature(view);
  return h('div', {},
    ui.showAdd ? subscriptionForm(null) : null,
    ui.showAddLinks ? linksForm() : null,
    h('div', { class: 'card' }, header, subList),
  );
}

function renderSubList(view) {
  if (view.subscriptions.length === 0) {
    return [h('p', { class: 'muted', text: '还没有订阅。点右上角“添加订阅”，或者“添加节点链接”粘贴单条节点。' })];
  }
  return view.subscriptions.map((sub) => {
    if (sub.kind === 'manual') return renderManualGroup(sub);
    if (ui.editing === sub.id) return subscriptionForm(sub);
    const selectable = sub.nodes.filter((node) => !node.helper).length;
    const interval = sub.intervalHours > 0 ? '每约 ' + sub.intervalHours + ' 小时自动更新' : '手动更新';
    const via = sub.updatedVia ? '（上次通过' + sub.updatedVia + '）' : '';
    return h('div', { class: 'sub-item' },
      h('div', { class: 'spread' },
        h('div', { class: 'grow' },
          h('h3', { text: sub.name }),
          h('div', { class: 'mono muted ellipsis', title: '点“编辑”可以看到完整地址', text: maskURL(sub.url) }),
          h('div', { class: 'muted small' },
            selectable + ' 个节点 · 更新于 ' + timeAgo(sub.updatedAt) + via + ' · ' + interval + ' · ' + UPDATE_VIA_LABELS[sub.updateVia || 'auto']),
          renderSubUserInfo(sub.userInfo),
        ),
        h('div', { class: 'row' },
          h('button', { class: 'small' + (sub.updating ? ' busy' : ''), text: '更新', disabled: sub.updating,
            'data-sub-id': sub.id,
            'data-action': 'update',
            onclick: (event) => act(event.currentTarget, () => api('POST', '/subscriptions/' + sub.id + '/update'), '已更新 ' + sub.name) }),
          h('button', { class: 'small', text: '编辑',
            'data-sub-id': sub.id,
            'data-action': 'edit',
            onclick: () => {
              ui.editing = sub.id;
              ui.showAdd = false;
              ui.showAddLinks = false;
              renderTabBody();
            } }),
          h('button', { class: 'small danger', text: '删除',
            'data-sub-id': sub.id,
            'data-action': 'delete',
            onclick: (event) => {
              if (!confirm('删除订阅“' + sub.name + '”？它的节点也会一起删除。')) return;
              act(event.currentTarget, () => api('DELETE', '/subscriptions/' + sub.id), '已删除');
            } }),
        ),
      ),
      sub.lastError ? h('div', { class: 'sub-error', text: '上次更新失败：' + sub.lastError }) : null,
    );
  });
}

// Nodes pasted as share links: no URL to update or edit, so each node is listed on its own.
function renderManualGroup(sub) {
  const nodes = sub.nodes.filter((node) => !node.helper);
  return h('div', { class: 'sub-item' },
    h('div', { class: 'spread' },
      h('div', { class: 'grow' },
        h('h3', { text: sub.name }),
        h('div', { class: 'muted small', text: nodes.length + ' 个节点 · 来自粘贴的分享链接，不会自动更新' }),
      ),
      h('div', { class: 'row' },
        h('button', { class: 'small danger', text: '全部删除',
          'data-sub-id': sub.id,
          'data-action': 'delete-all',
          onclick: (event) => {
            if (!confirm('删除“' + sub.name + '”里的全部 ' + nodes.length + ' 个节点？')) return;
            act(event.currentTarget, () => api('DELETE', '/subscriptions/' + sub.id), '已删除');
          } }),
      ),
    ),
    h('div', { class: 'node-list' }, nodes.map((node) =>
      h('div', { class: 'spread' },
        h('div', { class: 'grow' },
          h('div', { class: 'node-name', text: node.tag }),
          h('div', { class: 'node-meta', text: node.type.toUpperCase() + (node.server ? ' · ' + node.server + (node.port ? ':' + node.port : '') : '') }),
        ),
        h('button', { class: 'small danger', text: '删除',
          'data-sub-id': sub.id,
          'data-action': 'delete-node',
          'data-node-key': sub.id + '\0' + node.tag,
          onclick: (event) => {
            if (!confirm('删除节点“' + node.tag + '”？')) return;
            act(event.currentTarget, () => api('POST', '/nodes/delete', { subId: sub.id, tag: node.tag }), '已删除');
          } }),
      ))),
  );
}

function linksForm() {
  // A request that finishes after the form was cancelled and reopened must not close the new one.
  const formId = ++ui.linksFormSeq;
  const text = h('textarea', { id: 'link-text', rows: 5, required: true,
    placeholder: 'vless://…\nhy2://…\n每行一条，可以一次粘贴多条' });
  const submit = h('button', { class: 'primary', type: 'submit', text: '添加节点' });
  const close = () => {
    ui.showAddLinks = false;
    renderTabBody();
  };
  const form = h('form', { class: 'stack', onsubmit: async (event) => {
    event.preventDefault();
    let result = null;
    const ok = await act(submit, async () => {
      result = await api('POST', '/nodes/import', { links: text.value });
    }, null);
    if (!ok) return;
    toast('已添加 ' + result.added + ' 个节点' + (result.skipped ? '，' + result.skipped + ' 个已存在' : ''));
    if (result.failed && result.failed.length) {
      toast('有 ' + result.failed.length + ' 条没能添加：\n' + result.failed.join('\n'), true);
    }
    if (ui.showAddLinks && ui.linksFormSeq === formId) close();
  } },
  h('label', { class: 'field' }, '节点链接', text,
    h('span', { class: 'hint', text: '支持 vless://、vmess://、trojan://、ss://、hy2://（hysteria2://）、tuic://，比如从 v2rayN 里复制出来的节点' })),
  h('div', { class: 'form-actions' },
    h('button', { type: 'button', text: '取消', onclick: close }),
    submit,
  ));
  return h('div', { class: 'card' }, h('h2', { class: 'card-title', text: '添加节点链接' }), form);
}

function subscriptionForm(sub) {
  const editing = !!sub;
  const formId = ++ui.subFormSeq;
  const name = h('input', { type: 'text', placeholder: '不填就用域名', value: editing ? sub.name : '' });
  const url = h('input', { type: 'url', id: editing ? null : 'sub-url', placeholder: 'https://…', value: editing ? sub.url : '', required: true });
  const userAgent = h('input', { type: 'text', placeholder: '默认：sbpanel (sing-box; SFA compatible)', value: editing ? sub.userAgent : '' });
  const interval = h('input', { type: 'number', min: 0, max: 720, value: editing ? sub.intervalHours : 0 });
  const currentVia = editing ? sub.updateVia || 'auto' : 'auto';
  const updateVia = h('select', {}, Object.entries(UPDATE_VIA_LABELS).map(([value, label]) =>
    h('option', { value, text: label, selected: value === currentVia })));
  const initialKeywords = editing ? normalizeExcludeKeywords(sub.excludeKeywords) : [];
  const excludeKeywords = h('textarea', {
    rows: 2,
    placeholder: '剩余流量, 到期, 官网',
    value: editing && Array.isArray(sub.excludeKeywords) ? sub.excludeKeywords.join(', ') : '',
  });
  const submit = h('button', { class: 'primary', type: 'submit', text: editing ? '保存' : '添加并更新' });

  const close = () => {
    ui.showAdd = false;
    ui.editing = null;
    renderTabBody();
  };

  const form = h('form', { class: 'stack', onsubmit: async (event) => {
    event.preventDefault();
    const body = {
      name: name.value,
      url: url.value,
      userAgent: userAgent.value,
      intervalHours: Number(interval.value || 0),
      updateVia: updateVia.value,
    };
    const parsedKeywords = parseExcludeKeywords(excludeKeywords.value);
    if (!editing) {
      if (parsedKeywords.length > 0) body.excludeKeywords = parsedKeywords;
    } else if (!sameStringArray(parsedKeywords, initialKeywords)) {
      // Omit unchanged keywords so unrelated edits do not trigger a subscription re-fetch.
      body.excludeKeywords = parsedKeywords;
    }
    let errorStatus = 0;
    const ok = await act(submit, async () => {
      try {
        if (editing) await api('PUT', '/subscriptions/' + sub.id, body);
        else await api('POST', '/subscriptions', body);
      } catch (error) {
        errorStatus = error && typeof error.status === 'number' ? error.status : 0;
        throw error;
      }
    }, editing ? '已保存' : '订阅已添加');
    // HTTP 502 on add means the subscription was persisted and only its initial fetch failed.
    const stillOpen = editing ? ui.editing === sub.id : ui.showAdd;
    if ((ok || (!editing && errorStatus === 502)) && stillOpen && ui.subFormSeq === formId) close();
  } },
  h('div', { class: 'form-grid' },
    h('label', { class: 'field' }, '订阅地址', url,
      h('span', { class: 'hint', text: 'fscarmen 脚本的订阅：用 http://服务器:端口/UUID/sing-box 这个地址' })),
    h('label', { class: 'field' }, '名称', name),
  ),
  h('details', {
    class: 'advanced',
    open: Boolean(editing && (sub.userAgent || sub.intervalHours > 0 || currentVia !== 'auto' || initialKeywords.length > 0)),
  },
    h('summary', { text: '高级选项' }),
    h('div', { class: 'form-grid' },
      h('label', { class: 'field' }, 'User-Agent', userAgent,
        h('span', { class: 'hint', text: '订阅服务器按它决定返回哪种格式，一般不用改' })),
      h('label', { class: 'field' }, '更新方式', updateVia,
        h('span', { class: 'hint', text: '订阅地址里有你的账号密钥，走代理更新可以加密这次请求' })),
      h('label', { class: 'field' }, '自动更新间隔（小时，0 = 只手动更新）', interval,
        h('span', { class: 'hint', text: '默认只手动更新：固定时间拉订阅容易被识别。开了也会随机推迟一点' })),
      h('label', { class: 'field' }, '排除关键词', excludeKeywords,
        h('span', { class: 'hint', text: '按节点名不区分大小写过滤，支持逗号（, / ，）或换行分隔' })),
    ),
  ),
  h('div', { class: 'form-actions' },
    h('button', { type: 'button', text: '取消', onclick: close }),
    submit,
  ));

  return h('div', { class: editing ? 'sub-item' : 'card' },
    h('h2', { class: 'card-title', text: editing ? '编辑订阅' : '添加订阅' }),
    form,
  );
}

// ---------- connections tab ----------

function formatBytes(bytes) {
  const value = Math.max(0, Number(bytes) || 0);
  if (value < 1024) return Math.round(value) + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let scaled = value / 1024;
  let unitIndex = 0;
  while (scaled >= 1024 && unitIndex < units.length - 1) {
    scaled /= 1024;
    unitIndex++;
  }
  const fixed = scaled >= 100 ? scaled.toFixed(0) : scaled >= 10 ? scaled.toFixed(1) : scaled.toFixed(2);
  return fixed + ' ' + units[unitIndex];
}

function formatRate(bytesPerSec) {
  return formatBytes(bytesPerSec) + '/s';
}

function connectionTarget(meta) {
  const m = meta || {};
  const host = m.host || m.destinationIP || '未知目标';
  return m.destinationPort ? formatHostPort(host, m.destinationPort) : host;
}

function connectionRule(conn) {
  if (!conn || !conn.rule) return '';
  return conn.rulePayload ? conn.rule + '(' + conn.rulePayload + ')' : conn.rule;
}

function connectionChains(conn) {
  const chains = conn && Array.isArray(conn.chains) ? conn.chains : [];
  if (chains.length === 0) return '';
  return [...chains].reverse().join(' → ');
}

function connectionSource(meta) {
  const m = meta || {};
  if (!m.sourceIP) return '';
  return m.sourcePort ? formatHostPort(m.sourceIP, m.sourcePort) : m.sourceIP;
}

function setTextIfChanged(el, text) {
  if (el && el.textContent !== text) el.textContent = text;
}

function connectionsListSignature(snap, running, list) {
  if (!snap && !ui.connectionsError) return JSON.stringify({ state: 'loading' });
  if (!snap) return JSON.stringify({ state: 'error' });
  if (!running) return JSON.stringify({ state: 'stopped' });
  if (list.length === 0) return JSON.stringify({ state: 'empty' });
  return JSON.stringify({
    state: 'list',
    items: list.map((conn) => {
      const meta = conn.metadata || {};
      return [
        conn.id == null ? '' : String(conn.id),
        connectionTarget(meta),
        meta.network ? String(meta.network).toUpperCase() : '',
        meta.type || '',
        connectionRule(conn),
        connectionChains(conn),
        connectionSource(meta),
        conn.start ? timeAgo(conn.start) : '',
        formatBytes(conn.download),
        formatBytes(conn.upload),
      ];
    }),
  });
}

// Mounts summary controls once so 2s polls update metrics in place without swallowing clicks or focus.
function renderConnectionsTab() {
  const closeAllButton = h('button', {
    id: 'connections-close-all',
    type: 'button',
    class: 'small danger',
    text: '全部断开',
    disabled: true,
    onclick: async (event) => {
      const currentList = ui.connections && ui.connections.running ? ui.connections.connections : [];
      if (currentList.length === 0) return;
      if (!confirm('断开全部 ' + currentList.length + ' 条活跃连接？')) return;
      ui.connectionsReqSeq++;
      await act(event.currentTarget, () => api('DELETE', '/connections'), '已断开全部连接');
      refreshConnections(true);
    },
  });

  const summaryCard = h('div', { id: 'connections-summary', class: 'card stack' },
    h('div', { class: 'spread' },
      h('h2', { text: '实时连接' }),
      h('div', { class: 'row' },
        h('span', { class: 'muted small', text: '每 2 秒刷新' }),
        closeAllButton,
      ),
    ),
    h('div', { class: 'row' },
      h('span', { id: 'connections-count', class: 'badge accent', text: '活跃连接 0' }),
      h('span', { id: 'connections-down-rate', class: 'badge good', text: '下载 0 B/s' }),
      h('span', { id: 'connections-up-rate', class: 'badge warn', text: '上传 0 B/s' }),
      h('span', { id: 'connections-totals', class: 'muted small mono', text: '累计 ↓ 0 B · ↑ 0 B' }),
    ),
    h('div', { id: 'connections-error', class: 'sub-error hidden', hidden: true, role: 'alert' }),
  );

  const listCard = h('div', { id: 'connections-list', class: 'card' });
  const container = h('div', { id: 'connections-view' }, summaryCard, listCard);
  queueMicrotask(renderConnections);
  return container;
}

function renderConnections() {
  const container = $('#connections-view');
  const listCard = $('#connections-list');
  if (!container || !listCard) return;

  const snap = ui.connections;
  const running = !!(snap && snap.running);
  const list = running ? snap.connections : [];

  const closeAllButton = $('#connections-close-all');
  if (closeAllButton && !closeAllButton.classList.contains('busy')) {
    closeAllButton.disabled = !running || list.length === 0;
  }

  setTextIfChanged($('#connections-count'), '活跃连接 ' + list.length);
  setTextIfChanged($('#connections-down-rate'), '下载 ' + formatRate(ui.connectionsRate.down));
  setTextIfChanged($('#connections-up-rate'), '上传 ' + formatRate(ui.connectionsRate.up));
  setTextIfChanged(
    $('#connections-totals'),
    '累计 ↓ ' + formatBytes(snap ? snap.downloadTotal : 0) + ' · ↑ ' + formatBytes(snap ? snap.uploadTotal : 0),
  );

  const errorEl = $('#connections-error');
  if (errorEl) {
    const hasError = !!ui.connectionsError;
    setTextIfChanged(errorEl, ui.connectionsError || '');
    errorEl.hidden = !hasError;
    errorEl.classList.toggle('hidden', !hasError);
  }

  if (hasSelectionIn(listCard)) return;

  const sig = connectionsListSignature(snap, running, list);
  if (listCard._renderedSig === sig) return;
  listCard._renderedSig = sig;

  const active = document.activeElement;
  const focusedConnId = active && listCard.contains(active) && active.hasAttribute('data-conn-id')
    ? active.getAttribute('data-conn-id')
    : null;

  let listContent;
  if (!snap && !ui.connectionsError) {
    listContent = [h('div', { class: 'empty' }, h('p', { text: '读取连接中…' }))];
  } else if (!snap) {
    listContent = [h('div', { class: 'empty' },
      h('h2', { text: '读取连接失败' }),
      h('p', { text: '暂时无法获取活跃连接，请查看上方错误提示或稍后重试。' }),
    )];
  } else if (!running) {
    listContent = [h('div', { class: 'empty' },
      h('h2', { text: 'sing-box 未运行' }),
      h('p', { text: '启动代理后，这里会实时显示活跃连接、速率和规则命中。' }),
    )];
  } else if (list.length === 0) {
    listContent = [h('div', { class: 'empty' },
      h('h2', { text: '当前没有活跃连接' }),
      h('p', { text: '有流量经过代理时，连接会实时出现在这里。' }),
    )];
  } else {
    listContent = list.map((conn) => renderConnectionItem(conn));
  }

  listCard.replaceChildren(...listContent);

  if (focusedConnId !== null && focusedConnId !== '') {
    for (const button of listCard.querySelectorAll('button[data-conn-id]')) {
      if (button.getAttribute('data-conn-id') === focusedConnId) {
        button.focus({ preventScroll: true });
        break;
      }
    }
  }
}

function renderConnectionItem(conn) {
  const meta = conn.metadata || {};
  const ruleText = connectionRule(conn);
  const chainText = connectionChains(conn);
  const sourceText = connectionSource(meta);
  const connId = conn.id == null ? '' : String(conn.id);
  return h('div', { class: 'sub-item' },
    h('div', { class: 'spread' },
      h('div', { class: 'grow' },
        h('div', { class: 'row' },
          h('span', { class: 'node-name mono break', text: connectionTarget(meta) }),
          meta.network ? h('span', { class: 'badge', text: String(meta.network).toUpperCase() }) : null,
          meta.type ? h('span', { class: 'badge', text: meta.type }) : null,
        ),
        h('div', { class: 'node-meta row' },
          ruleText ? h('span', { class: 'badge', text: '规则：' + ruleText }) : null,
          chainText ? h('span', { class: 'badge accent', text: chainText }) : null,
          sourceText ? h('span', { class: 'mono', text: '来源 ' + sourceText }) : null,
          conn.start ? h('span', { text: '建立于 ' + timeAgo(conn.start) }) : null,
        ),
      ),
      h('div', { class: 'row' },
        h('span', {
          class: 'mono small muted',
          text: '↓ ' + formatBytes(conn.download) + ' · ↑ ' + formatBytes(conn.upload),
        }),
        h('button', {
          type: 'button',
          class: 'small danger',
          text: '断开',
          'data-conn-id': connId || null,
          onclick: async (event) => {
            ui.connectionsReqSeq++;
            await act(
              event.currentTarget,
              () => api('DELETE', '/connections/' + encodeURIComponent(conn.id)),
              '已断开连接',
            );
            refreshConnections(true);
          },
        }),
      ),
    ),
  );
}

// ---------- logs tab ----------

function renderLogLine(line) {
  let cls = '';
  if (line.startsWith('[sbpanel]')) cls = 'log-panel';
  else if (/\b(ERROR|FATAL|PANIC)\b/.test(line)) cls = 'log-error';
  else if (/\bWARN\b/.test(line)) cls = 'log-warn';
  return h('div', { class: cls, text: line });
}

function renderLogsTab() {
  const pre = h('pre', { class: 'log', id: 'log-view' });
  pre.addEventListener('scroll', () => {
    ui.followLogs = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 8;
  });
  const result = h('div', { class: 'card' },
    h('div', { class: 'spread card-title' },
      h('h2', { text: 'sing-box 日志' }),
      h('span', { class: 'muted small', text: '最近 500 行，每 2 秒刷新' })),
    pre,
  );
  queueMicrotask(renderLogs);
  return result;
}

function renderLogs() {
  const pre = $('#log-view');
  if (!pre) return;
  if (pre._logEpoch === ui.logEpoch && pre._renderedSeq === ui.logSeq && pre._renderedCount === ui.logs.length) {
    return;
  }
  // Defer DOM updates while the user holds a text selection inside the log viewer.
  if (hasSelectionIn(pre)) return;

  if (ui.logs.length === 0) {
    pre._logEpoch = ui.logEpoch;
    pre._renderedSeq = ui.logSeq;
    pre._renderedCount = 0;
    pre._empty = true;
    pre.textContent = '（还没有日志）';
    return;
  }

  const canAppend = pre._logEpoch === ui.logEpoch
    && !pre._empty
    && typeof pre._renderedSeq === 'number'
    && ui.logSeq > pre._renderedSeq
    && (ui.logSeq - pre._renderedSeq) < ui.logs.length;

  if (canAppend) {
    const delta = ui.logSeq - pre._renderedSeq;
    const added = ui.logs.slice(ui.logs.length - delta);
    const fragment = document.createDocumentFragment();
    for (const line of added) fragment.append(renderLogLine(line));
    pre.append(fragment);
    while (pre.childNodes.length > LOG_BUFFER_LIMIT) {
      pre.removeChild(pre.firstChild);
    }
  } else {
    pre.replaceChildren(...ui.logs.map(renderLogLine));
  }

  pre._logEpoch = ui.logEpoch;
  pre._renderedSeq = ui.logSeq;
  pre._renderedCount = ui.logs.length;
  pre._empty = false;
  if (ui.followLogs) pre.scrollTop = pre.scrollHeight;
}

// ---------- settings tab ----------

function renderSettings() {
  const view = ui.view;
  if (!view) return h('div');
  const settings = view.settings;

  const listenOptions = [['127.0.0.1', '仅本机（127.0.0.1）'], ['0.0.0.0', '局域网也能用（0.0.0.0）']];
  if (!listenOptions.some(([value]) => value === settings.listenAddr)) listenOptions.push([settings.listenAddr, settings.listenAddr]);
  const listenAddr = h('select', {}, listenOptions.map(([value, label]) =>
    h('option', { value, text: label, selected: value === settings.listenAddr })));
  const listenPort = h('input', { type: 'number', min: 1, max: 65535, value: settings.listenPort });
  const proxyUser = h('input', { type: 'text', value: settings.proxyUser, autocomplete: 'off' });
  const proxyPass = h('input', { id: 'settings-proxy-pass', type: 'password', value: settings.proxyPass, autocomplete: 'off' });
  const togglePass = h('button', {
    type: 'button',
    class: 'small password-toggle',
    text: '显示',
    'aria-label': '显示代理密码',
    'aria-pressed': 'false',
    onclick: () => {
      const showing = proxyPass.type === 'text';
      proxyPass.type = showing ? 'password' : 'text';
      togglePass.textContent = showing ? '显示' : '隐藏';
      togglePass.setAttribute('aria-label', showing ? '显示代理密码' : '隐藏代理密码');
      togglePass.setAttribute('aria-pressed', showing ? 'false' : 'true');
    },
  });
  const dnsServer = h('input', { type: 'text', value: settings.dnsServer });
  const strategies = [['', '默认'], ['prefer_ipv4', '优先 IPv4'], ['prefer_ipv6', '优先 IPv6'], ['ipv4_only', '只用 IPv4'], ['ipv6_only', '只用 IPv6']];
  const dnsStrategy = h('select', {}, strategies.map(([value, label]) =>
    h('option', { value, text: label, selected: value === settings.dnsStrategy })));
  const testUrl = h('input', { type: 'url', value: settings.testUrl });
  const levels = ['trace', 'debug', 'info', 'warn', 'error', 'fatal', 'panic'];
  const logLevel = h('select', {}, levels.map((level) =>
    h('option', { value: level, text: level, selected: level === settings.logLevel })));
  const bypassChina = h('input', { type: 'checkbox', checked: !!settings.bypassChina });
  const save = h('button', { class: 'primary', type: 'submit', text: '保存并应用' });

  const settingsForm = h('form', { class: 'card stack', id: 'settings-form', onsubmit: async (event) => {
    event.preventDefault();
    const ok = await act(save, () => api('PUT', '/settings', {
      listenAddr: listenAddr.value,
      listenPort: Number(listenPort.value),
      proxyUser: proxyUser.value,
      proxyPass: proxyPass.value,
      dnsServer: dnsServer.value,
      dnsStrategy: dnsStrategy.value,
      testUrl: testUrl.value,
      logLevel: logLevel.value,
      bypassChina: bypassChina.checked,
    }), '设置已保存');
    if (ok) renderTabBody();
  } },
  h('h2', { text: '分流' }),
  h('label', { class: 'check' }, bypassChina, '绕过大陆：国内网站和 IP 直连，其他走代理'),
  h('span', { class: 'muted small', text: '和 v2rayN 的“绕过大陆”一样，用 sing-box 官方的 geosite-cn、geoip-cn 规则。关掉时只有内网地址直连，其余全部走代理。' }),
  renderRuleSetStatus(view),
  h('h2', { text: '代理设置' }),
  h('div', { class: 'form-grid' },
    h('label', { class: 'field' }, '谁能用这个代理', listenAddr),
    h('label', { class: 'field' }, '代理端口', listenPort),
    h('label', { class: 'field' }, '代理用户名（可选）', proxyUser,
      h('span', { class: 'hint', text: '选“局域网也能用”时建议设置' })),
    h('div', { class: 'field' },
      h('label', { for: 'settings-proxy-pass', text: '代理密码（可选）' }),
      h('div', { class: 'password-field' }, proxyPass, togglePass),
    ),
  ),
  h('h2', { text: 'DNS 与测速' }),
  h('div', { class: 'form-grid' },
    h('label', { class: 'field' }, 'DNS 服务器', dnsServer,
      h('span', { class: 'hint', text: 'local = 用系统 DNS；也可以填 223.5.5.5、tls://223.5.5.5、https://dns.alidns.com/dns-query' })),
    h('label', { class: 'field' }, 'DNS 策略', dnsStrategy),
    h('label', { class: 'field' }, '测速地址', testUrl),
    h('label', { class: 'field' }, '日志级别', logLevel),
  ),
  h('div', { class: 'form-actions' }, save));

  return h('div', {}, settingsForm, renderPanelCard(), renderKernelCard(), renderConfigCard(), renderBackupCard());
}

function ruleSetStatusInfo(view) {
  const rules = (view && view.ruleSets) || {};
  if (rules.present) {
    return {
      text: (rules.updatedAt ? '规则文件更新于 ' + timeAgo(rules.updatedAt) + '。' : '规则文件已就绪。')
        + '规则文件不会自动更新，隔几周手动点一次就行。',
      buttonText: '更新规则文件',
    };
  }
  return {
    text: '还没有下载规则文件。打开开关并保存时会自动下载（约 100 KB，优先走代理）。',
    buttonText: '下载规则文件',
  };
}

function updateRuleSetStatus(view) {
  const info = ruleSetStatusInfo(view);
  setTextIfChanged($('#ruleset-status-text'), info.text);
  setTextIfChanged($('#ruleset-update-btn'), info.buttonText);
}

function renderRuleSetStatus(view) {
  const info = ruleSetStatusInfo(view);
  return h('div', { class: 'row small muted' },
    h('span', { id: 'ruleset-status-text', class: 'grow', text: info.text }),
    h('button', {
      id: 'ruleset-update-btn',
      type: 'button',
      class: 'small',
      text: info.buttonText,
      onclick: (event) => act(event.currentTarget, () => api('POST', '/rulesets/update'), '规则文件已更新'),
    }));
}

// ---------- sing-box kernel ----------

function renderKernelCard() {
  const card = h('div', { class: 'card stack', id: 'kernel-card' }, h('h2', { text: 'sing-box 内核' }), h('p', { class: 'muted small', text: '读取中…' }));
  loadKernel();
  return card;
}

async function loadKernel() {
  try {
    ui.kernel = await api('GET', '/kernel');
  } catch {
    return;
  }
  renderKernelBody();
  if (ui.kernel.job && ui.kernel.job.running) scheduleKernelPoll();
}

function scheduleKernelPoll() {
  clearTimeout(ui.kernelPoll);
  ui.kernelPoll = setTimeout(async () => {
    if (ui.tab !== 'settings') return;
    const wasRunning = ui.kernel && ui.kernel.job && ui.kernel.job.running;
    await loadKernel();
    const job = ui.kernel && ui.kernel.job;
    if (wasRunning && job && !job.running) {
      if (job.error) toast('升级失败：' + job.error, true);
      else toast(job.message || '升级完成');
      refresh();
    }
  }, 1000);
}

function compareVersions(a, b) {
  const parse = (v) => {
    const [core, pre] = String(v).replace(/^v/, '').split('-', 2);
    return { nums: core.split('.').map(Number), pre: pre || '' };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < 3; i++) {
    if ((x.nums[i] || 0) !== (y.nums[i] || 0)) return (x.nums[i] || 0) - (y.nums[i] || 0);
  }
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  return x.pre.localeCompare(y.pre, 'en', { numeric: true });
}

function renderKernelBody() {
  const card = $('#kernel-card');
  const kernel = ui.kernel;
  if (!card || !kernel) return;
  const job = kernel.job || {};
  const active = kernel.active || {};
  const installed = !!active.path;
  const sourceLabel = kernel.source === 'managed' ? '面板安装的版本' : '系统自带（' + active.path + '）';

  const rows = [
    h('div', { class: 'spread' },
      h('div', {},
        h('div', { class: 'status-node', text: !installed ? '还没有安装 sing-box' : active.version ? 'sing-box ' + active.version : '版本未知' }),
        h('div', { class: 'muted small', text: installed ? '正在使用：' + sourceLabel : '点“检查更新”，然后安装稳定版' })),
      h('button', { text: '检查更新', disabled: job.running || !kernel.supported,
        title: '只在你点的时候访问 GitHub，不会自动检查',
        onclick: async (event) => {
          await act(event.currentTarget, async () => { ui.kernel = await api('POST', '/kernel/check'); }, null);
          renderKernelBody(); // after act, so its finally block does not touch a replaced button
        } })),
  ];

  if (!kernel.supported) rows.push(h('p', { class: 'muted small', text: '这台机器的系统或架构暂不支持在面板里升级。' }));

  if (job.running) {
    const percent = job.total ? Math.floor((job.done / job.total) * 100) : 0;
    rows.push(h('div', { class: 'notice', text: '正在安装 ' + job.tag + '：' + job.stage + (job.stage === '下载中' && job.total ? '（' + percent + '%）' : '') }));
  }

  const releases = kernel.releases;
  if (releases) {
    const offers = [];
    for (const [release, label] of [[releases.stable, '稳定版'], [releases.prerelease, '测试版']]) {
      if (!release) continue;
      const cmp = active.version ? compareVersions(release.version, active.version) : 1;
      offers.push(h('div', { class: 'spread sub-item' },
        h('div', {},
          h('div', {}, label + ' ' + release.version + (cmp === 0 ? '（正在使用）' : cmp < 0 ? '（比现在的旧）' : '')),
          h('div', { class: 'muted small', text: '发布于 ' + timeAgo(release.publishedAt) })),
        h('button', { class: cmp > 0 ? 'primary small' : 'small', disabled: job.running || cmp === 0,
          text: cmp > 0 ? '升级到 ' + release.version : '安装这个版本',
          onclick: (event) => {
            const tip = label === '测试版' ? '测试版可能有问题，' : '';
            if (!confirm(tip + '安装 sing-box ' + release.version + '？\n会先用新版本检查当前配置，通过后才切换；启动失败会自动换回原来的版本。')) return;
            act(event.currentTarget, async () => {
              await api('POST', '/kernel/install', { tag: release.tag });
              await loadKernel();
              scheduleKernelPoll();
            }, '开始下载，完成后会提示');
          } })));
    }
    rows.push(h('div', { class: 'muted small', text: '检查于 ' + timeAgo(releases.checkedAt) + '（通过' + releases.via + '）' }));
    rows.push(...offers);
  }

  const extra = [];
  if (kernel.previous) {
    extra.push(h('button', { class: 'small', disabled: job.running, text: '回退到 ' + (kernel.previous.version || '上一个版本'),
      onclick: (event) => {
        if (!confirm('换回 sing-box ' + (kernel.previous.version || '上一个版本') + '？')) return;
        act(event.currentTarget, async () => { await api('POST', '/kernel/rollback'); await loadKernel(); }, '已回退');
      } }));
  }
  if (kernel.source === 'managed' && kernel.system) {
    extra.push(h('button', { class: 'small', disabled: job.running, text: '改用系统自带的 ' + (kernel.system.version || ''),
      onclick: (event) => act(event.currentTarget, async () => { await api('POST', '/kernel/use-system'); await loadKernel(); }, '已改用系统自带的 sing-box') }));
  }
  if (extra.length) rows.push(h('div', { class: 'row' }, extra));
  if (job.error && !job.running) rows.push(h('div', { class: 'sub-error', text: '上次升级失败：' + job.error }));

  card.replaceChildren(h('h2', { text: 'sing-box 内核' }), ...rows);
}

// ---------- sbpanel itself ----------

function renderPanelCard() {
  const card = h('div', { class: 'card stack', id: 'panel-card' }, h('h2', { text: 'sbpanel 版本' }), h('p', { class: 'muted small', text: '读取中…' }));
  loadPanel();
  return card;
}

async function loadPanel() {
  try {
    ui.panel = await api('GET', '/panel');
  } catch {
    return;
  }
  renderPanelBody();
  if (ui.panel.job && ui.panel.job.running) schedulePanelPoll();
}

// Keeps polling on every tab: when the download is done the panel restarts, and the
// page has to reload to get the new version's web files.
function schedulePanelPoll() {
  clearTimeout(ui.panelPoll);
  ui.panelPoll = setTimeout(async () => {
    const before = (ui.panel && ui.panel.job) || {};
    let panel;
    try {
      panel = await api('GET', '/panel');
    } catch (error) {
      if (error.status === 0) waitForRestart();
      else schedulePanelPoll();
      return;
    }
    const job = panel.job || {};
    if (before.running && !job.running && !job.error) {
      waitForRestart(); // a fresh process answered: the restart already happened
      return;
    }
    ui.panel = panel;
    renderPanelBody();
    if (job.running) schedulePanelPoll();
    else if (before.running && job.error) toast('升级失败：' + job.error, true);
  }, 1000);
}

async function waitForRestart() {
  if (ui.restarting) return;
  ui.restarting = true;
  clearTimeout(ui.panelPoll);
  setOffline('sbpanel 正在重启，稍等几秒…');
  renderPanelBody();
  const started = Date.now();
  while (Date.now() - started < 180000) {
    await new Promise((resolve) => setTimeout(resolve, 1500));
    try {
      const response = await fetch('/api/health', { cache: 'no-store' });
      if (response.ok) {
        location.reload();
        return;
      }
    } catch {
      /* still restarting */
    }
  }
  ui.restarting = false;
  setOffline('sbpanel 没有重新启动起来，请在服务器上运行 sbpanel status 和 sbpanel logs 查看');
}

function rememberSwitch(target) {
  try {
    sessionStorage.setItem('sbpanel-switch', target);
  } catch {
    /* private mode: no message after the reload */
  }
}

// After the reload, says whether the switch to the new version worked.
async function reportSwitch() {
  let target = null;
  try {
    target = sessionStorage.getItem('sbpanel-switch');
    sessionStorage.removeItem('sbpanel-switch');
  } catch {
    return;
  }
  if (!target) return;
  try {
    const panel = await api('GET', '/panel');
    if (compareVersions(panel.version, target) === 0) toast('sbpanel 已切换到 ' + panel.version);
    else toast(panel.lastError || '没有切换成功，现在还是 ' + panel.version, true);
  } catch {
    /* the state poll shows connection problems */
  }
}

function renderPanelBody() {
  const card = $('#panel-card');
  const panel = ui.panel;
  if (!card || !panel) return;
  const job = panel.job || {};
  const busy = job.running || ui.restarting;

  const rows = [
    h('div', { class: 'spread' },
      h('div', {},
        h('div', { class: 'status-node', text: 'sbpanel ' + panel.version }),
        h('div', { class: 'muted small', text: panel.managed ? '在网页里升级的版本（安装时是 ' + panel.baseVersion + '）' : '安装时的版本' })),
      h('button', { text: '检查更新', disabled: busy || !panel.supported,
        title: '只在你点的时候访问 GitHub（不用 API，没有次数限制），优先走已启动的代理',
        onclick: async (event) => {
          await act(event.currentTarget, async () => { ui.panel = await api('POST', '/panel/check'); }, null);
          renderPanelBody();
        } })),
  ];

  if (!panel.supported) rows.push(h('p', { class: 'muted small', text: panel.unsupported }));

  if (ui.restarting) {
    rows.push(h('div', { class: 'notice', text: '正在重启，面板和代理会中断几秒钟…' }));
  } else if (job.running) {
    const percent = job.total ? Math.floor((job.done / job.total) * 100) : 0;
    rows.push(h('div', { class: 'notice', text: (job.tag ? '正在升级到 ' + job.tag + '：' : '') + job.stage
      + (job.stage === '下载中' && job.total ? '（' + percent + '%）' : '') }));
  }

  const release = panel.release;
  if (release) {
    const cmp = compareVersions(release.version, panel.version);
    rows.push(h('div', { class: 'muted small', text: '检查于 ' + timeAgo(release.checkedAt) + '（通过' + release.via + '）' }));
    rows.push(h('div', { class: 'spread sub-item' },
      h('div', {},
        h('div', {}, '最新版 ' + release.tag + (cmp === 0 ? '（正在使用）' : cmp < 0 ? '（比现在的旧）' : '')),
        h('div', { class: 'muted small' },
          h('a', { href: release.url, target: '_blank', rel: 'noopener noreferrer', text: '查看更新说明' }))),
      cmp > 0 ? h('button', { class: 'primary small', disabled: busy || !panel.supported, text: '升级到 ' + release.tag,
        onclick: (event) => {
          if (!confirm('升级 sbpanel 到 ' + release.tag + '？\n\n下载优先走已启动的代理，按 SHA-256 校验。'
            + '下载完面板会自动重启，代理会中断几秒钟；新版本启动失败会自动换回现在的版本。')) return;
          act(event.currentTarget, async () => {
            await api('POST', '/panel/install', { tag: release.tag });
            rememberSwitch(release.tag);
            await loadPanel();
            schedulePanelPoll();
          }, '开始下载，完成后面板会自动重启');
        } }) : null));
  }

  if (panel.managed && panel.previous) {
    rows.push(h('div', { class: 'row' },
      h('button', { class: 'small', disabled: busy, text: '回退到 ' + panel.previous,
        onclick: (event) => {
          if (!confirm('换回 sbpanel ' + panel.previous + '？面板会重启，代理会中断几秒钟。')) return;
          act(event.currentTarget, async () => {
            await api('POST', '/panel/rollback');
            rememberSwitch(panel.previous);
            ui.panel.job = { running: true, stage: '重启中' };
            renderPanelBody();
            schedulePanelPoll();
          }, null);
        } })));
  }
  if (panel.lastError) rows.push(h('div', { class: 'sub-error', text: panel.lastError }));
  if (job.error && !job.running) rows.push(h('div', { class: 'sub-error', text: '上次升级失败：' + job.error }));

  card.replaceChildren(h('h2', { text: 'sbpanel 版本' }), ...rows);
}

function renderConfigCard() {
  const pre = h('pre', { class: 'code hidden' });
  const button = h('button', { text: '查看', onclick: async () => {
    if (!pre.classList.contains('hidden')) {
      pre.classList.add('hidden');
      button.textContent = '查看';
      return;
    }
    try {
      const response = await fetch('/api/config', { credentials: 'same-origin' });
      pre.textContent = response.ok ? await response.text() : '还没有生成配置（先添加订阅）';
    } catch {
      pre.textContent = '读取失败';
    }
    pre.classList.remove('hidden');
    button.textContent = '收起';
  } });
  return h('div', { class: 'card stack' },
    h('div', { class: 'spread' },
      h('div', {},
        h('h2', { text: '生成的 sing-box 配置' }),
        h('div', { class: 'muted small', text: '只读，排查问题用。密码、UUID、密钥等敏感字段已打码，仍建议不要随意分享。' })),
      button),
    pre,
  );
}

function parseDownloadFilename(disposition, fallback) {
  if (!disposition) return fallback;
  const match = /filename="([^"]+)"/i.exec(disposition) || /filename=([^;\s]+)/i.exec(disposition);
  if (!match || !match[1]) return fallback;
  const cleaned = match[1].trim().replace(/[/\\]/g, '_');
  return cleaned || fallback;
}

function renderBackupCard() {
  const exportBtn = h('button', {
    type: 'button',
    text: '导出配置备份',
    onclick: () => act(exportBtn, async () => {
      let response;
      try {
        response = await fetch('/api/backup', {
          credentials: 'same-origin',
          headers: { 'X-SBPanel': '1' },
        });
      } catch {
        throw new ApiError('连不上面板，请检查网络或 sbpanel 是否在运行', 0);
      }
      if (!response.ok) {
        let data = null;
        try {
          data = await response.json();
        } catch {
          data = null;
        }
        throw new ApiError((data && data.error) || response.statusText || '导出配置备份失败', response.status);
      }
      const blob = await response.blob();
      const filename = parseDownloadFilename(response.headers.get('Content-Disposition'), 'sbpanel-backup.json');
      const objectUrl = URL.createObjectURL(blob);
      const link = h('a', { href: objectUrl, download: filename, class: 'hidden' });
      document.body.append(link);
      try {
        link.click();
      } finally {
        link.remove();
        // Defer revocation so the browser has time to initiate the file download.
        setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      }
    }, '配置备份已导出'),
  });

  const importBtn = h('button', {
    type: 'button',
    text: '导入配置备份',
    onclick: () => fileInput.click(),
  });

  const fileInput = h('input', {
    type: 'file',
    accept: '.json,application/json',
    class: 'hidden',
    onchange: async () => {
      try {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        if (file.size > 16 * 1024 * 1024) {
          toast('备份文件过大，最大支持 16 MiB', true);
          return;
        }
        let text;
        try {
          text = await file.text();
        } catch {
          toast('读取备份文件失败', true);
          return;
        }
        if (!confirm('导入备份将覆盖当前的订阅、手动节点、代理设置和运行开关（本机内部 API 端口与密钥会保留）。\n\n确定要继续导入吗？')) {
          return;
        }
        let result = null;
        const ok = await act(importBtn, async () => {
          let response;
          try {
            response = await fetch('/api/backup/import', {
              method: 'POST',
              credentials: 'same-origin',
              headers: {
                'X-SBPanel': '1',
                'Content-Type': 'application/json',
              },
              body: text,
            });
          } catch {
            throw new ApiError('连不上面板，请检查网络或 sbpanel 是否在运行', 0);
          }
          let data = null;
          try {
            data = await response.json();
          } catch {
            data = null;
          }
          if (!response.ok) {
            throw new ApiError((data && data.error) || response.statusText || '导入配置备份失败', response.status);
          }
          result = data;
        }, null);
        if (ok) {
          if (result && result.view) {
            result.view.subscriptions = (result.view.subscriptions || []).map((sub) => ({ ...sub, nodes: sub.nodes || [] }));
            ui.view = result.view;
          }
          renderTabBody();
          renderDynamic();
          const subCount = result && typeof result.subscriptions === 'number' ? result.subscriptions : 0;
          const nodeCount = result && typeof result.nodes === 'number' ? result.nodes : 0;
          toast('已导入配置备份：' + subCount + ' 个订阅，' + nodeCount + ' 个节点');
        }
      } finally {
        fileInput.value = '';
      }
    },
  });

  return h('div', { class: 'card stack', id: 'backup-card' },
    h('div', { class: 'spread' },
      h('div', {},
        h('h2', { text: '配置备份与迁移' }),
        h('div', { class: 'muted small', text: '一键导出或导入订阅、手动节点与代理设置。备份文件包含订阅地址与节点凭据，请妥善保管。' })),
      h('div', { class: 'row' }, exportBtn, importBtn)),
    fileInput,
  );
}

// ---------- start ----------

async function boot() {
  render();
  await refresh();
  reportSwitch();
  if (ui.tab === 'logs') refreshLogs();
  if (ui.tab === 'connections') refreshConnections(true);
  setInterval(() => {
    if (!document.hidden) refresh();
  }, 3000);
  setInterval(() => {
    if (!document.hidden) refreshLogs();
  }, 2000);
  setInterval(() => {
    if (!document.hidden) refreshConnections();
  }, 2000);
}

boot();
