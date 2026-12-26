// Stock Trend Alerts dashboard. Data files are encrypted; each user unlocks the data key with their own password.
const TABS = ['trendStarts', 'trendEnds', 'watchlist', 'news', 'alerts', 'logins'];
const state = {
  tab: 'trendStarts', date: null, snap: null, prev: null, news: null, dates: [], snapDates: [], newsDates: [],
  sort: {}, newsSort: '', q: '', index: null, user: null, role: null, app: null, backend: null, logins: null,
};
const $ = (s) => document.querySelector(s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = (v, d = 2) => (v === null || v === undefined || v === '' ? '–' : Number(v).toLocaleString('en-IN', { maximumFractionDigits: d }));
const pct = (v) => (v == null ? '–' : `<span class="${v > 0 ? 'up' : v < 0 ? 'down' : ''}">${fmt(v)}%</span>`);
const chart = (t) => `<a href="https://www.tradingview.com/chart/?symbol=NSE:${encodeURIComponent(t)}" target="_blank" rel="noopener">${esc(t)}</a>`;
const when = (iso) => new Date(iso).toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });

// ---------- crypto (matches scripts/lib.mjs) ----------
const SESSION_KEY = 'stockDashSession';
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let dataKey = null;

async function userId(name) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`stock-dash:${name.trim().toLowerCase()}`));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function passwordKey(password, saltB64) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(saltB64), iterations: 250000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function openBox(key, box) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.data));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function useDataKey(kB64) {
  dataKey = await crypto.subtle.importKey('raw', unb64(kB64), 'AES-GCM', false, ['decrypt']);
}
// Returns { k, user, role } or null if the username/password is wrong
async function unlock(index, name, password) {
  const id = await userId(name);
  const e = (index.users || []).find((u) => u.id === id);
  if (!e) return null;
  try { return await openBox(await passwordKey(password, e.salt), e); } catch { return null; }
}
async function load(file) {
  const res = await fetch(`data/${file}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`${file}: ${res.status}`);
  const json = await res.json();
  return json?.enc ? openBox(dataKey, json) : json;
}

// ---------- backends: Sync buttons + login log ----------
const deviceName = () => {
  const ua = navigator.userAgent;
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iPhone/iPad' : /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Unknown';
  const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  return `${br} on ${os}`;
};

// On your PC: the local server runs the scripts itself and keeps the login log in logs/logins.jsonl
const localBackend = {
  name: 'local',
  async sync(job, status) {
    status(job === 'all' ? 'Fetching everything… (about 30 seconds)' : 'Fetching… (about 15 seconds)');
    const res = await fetch('api/sync', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ job }) });
    const r = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(r.error || `HTTP ${res.status}`);
    return r.output;
  },
  log: (entry) => fetch('api/log', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(entry) }),
  logins: () => fetch('api/log', { cache: 'no-store' }).then((r) => r.json()),
};

// Online: starts the GitHub Actions workflows and keeps the login log as comments on an issue in the private repo
function githubBackend(app) {
  const LOG_TITLE = 'Dashboard login log';
  const WORKFLOWS = { trends: ['update.yml'], news: ['news.yml'], all: ['news.yml', 'update.yml'] };
  const gh = async (p, opts = {}) => {
    const res = await fetch(`https://api.github.com/repos/${app.repo}${p}`, {
      ...opts,
      headers: { Authorization: `Bearer ${app.token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(opts.body ? { 'Content-Type': 'application/json' } : {}) },
    });
    if (!res.ok) throw new Error(`GitHub said ${res.status}: ${(await res.text()).slice(0, 120)}`);
    return { data: res.status === 204 ? null : await res.json(), link: res.headers.get('link') || '' };
  };
  let issueNo = null;
  const logIssue = async () => {
    if (issueNo) return issueNo;
    const { data } = await gh('/issues?state=all&per_page=100');
    issueNo = data.find((i) => i.title === LOG_TITLE && !i.pull_request)?.number;
    if (!issueNo) issueNo = (await gh('/issues', { method: 'POST', body: JSON.stringify({ title: LOG_TITLE, body: 'Each comment is one dashboard sign-in. Written automatically.' }) })).data.number;
    return issueNo;
  };
  return {
    name: 'github',
    async sync(job, status) {
      const started = Date.now() - 60000; // allow for clock differences
      for (const wf of WORKFLOWS[job]) await gh(`/actions/workflows/${wf}/dispatches`, { method: 'POST', body: JSON.stringify({ ref: app.ref || 'main' }) });
      status('Started. Waiting for GitHub to run it (usually 1–2 minutes)…');
      const until = Date.now() + 12 * 60000;
      while (Date.now() < until) {
        await sleep(10000);
        const runs = (await gh('/actions/runs?event=workflow_dispatch&per_page=10')).data.workflow_runs
          .filter((r) => new Date(r.created_at).getTime() >= started).slice(0, WORKFLOWS[job].length);
        if (runs.length >= WORKFLOWS[job].length && runs.every((r) => r.status === 'completed')) {
          const failed = runs.filter((r) => r.conclusion !== 'success');
          if (failed.length) throw new Error(`${failed.map((r) => r.name).join(', ')} failed. Open the Actions tab on GitHub for details.`);
          return 'Fetched on GitHub.';
        }
        status(`Running on GitHub: ${runs.map((r) => `${r.name} (${r.status.replace('_', ' ')})`).join(', ') || 'queued'}…`);
      }
      throw new Error('GitHub is taking unusually long. Check the Actions tab.');
    },
    async log(entry) {
      const n = await logIssue();
      const body = `**${entry.user}** · ${entry.event} · ${entry.device}\n<!--${JSON.stringify({ ...entry, at: new Date().toISOString() })}-->`;
      await gh(`/issues/${n}/comments`, { method: 'POST', body: JSON.stringify({ body }) });
    },
    async logins() {
      const n = await logIssue();
      const first = await gh(`/issues/${n}/comments?per_page=100`);
      const last = Number(first.link.match(/[?&]page=(\d+)>; rel="last"/)?.[1] || 1);
      let comments = first.data;
      if (last > 1) comments = [...(await gh(`/issues/${n}/comments?per_page=100&page=${last - 1}`)).data, ...(await gh(`/issues/${n}/comments?per_page=100&page=${last}`)).data];
      return comments.map((c) => { try { return JSON.parse(c.body.match(/<!--(.*)-->/s)[1]); } catch { return null; } }).filter(Boolean).reverse();
    },
  };
}

async function detectBackend() {
  try {
    const r = await fetch('api/local', { cache: 'no-store' });
    if (r.ok && (await r.json()).ok) return localBackend;
  } catch { /* not the local server */ }
  return state.app?.repo && state.app?.token ? githubBackend(state.app) : null;
}

// ---------- tables ----------
const COLUMNS = {
  trend: [
    ['ticker', 'Ticker', (r, isNew) => chart(r.ticker) + (isNew ? '<span class="badge">NEW</span>' : '')],
    ['name', 'Company', (r) => `<span class="name">${esc(r.name)}</span>`],
    ['close', 'Close', (r) => fmt(r.close), 'num'],
    ['score', 'Signal Score', (r) => `<b>${fmt(r.score)}</b>`, 'num'],
    ['stockScore', 'Stock Score', (r) => fmt(r.stockScore), 'num'],
    ['marketCapCr', 'MCap (Cr)', (r) => fmt(r.marketCapCr, 0), 'num'],
    ['daysSinceSignal', 'Days', (r) => fmt(r.daysSinceSignal, 0), 'num'],
    ['priceChangePct', 'Chg %', (r) => pct(r.priceChangePct), 'num'],
    ['sentiment', 'Sentiment', (r) => `<span class="badge ${r.sentiment === 'Bullish' ? 'badge-up' : 'badge-down'}">${esc(r.sentiment)}</span>`],
  ],
  watchlist: [
    ['ticker', 'Ticker', (r) => chart(r.ticker)],
    ['name', 'Company', (r) => `<span class="name">${esc(r.name)}</span>`],
    ['trendScore', 'Trend Score', (r) => `<b class="${r.trendScore >= 7 ? 'up' : r.trendScore <= 4 ? 'down' : ''}">${fmt(r.trendScore)}</b>`, 'num'],
    ['stockScore', 'Stock Score', (r) => fmt(r.stockScore), 'num'],
    ['marketCapCr', 'MCap (Cr)', (r) => fmt(r.marketCapCr, 0), 'num'],
    ['priceToEarning', 'P/E', (r) => fmt(r.priceToEarning), 'num'],
    ['returnOver1month', '1M %', (r) => pct(r.returnOver1month), 'num'],
    ['returnOver1year', '1Y %', (r) => pct(r.returnOver1year), 'num'],
    ['status', 'Signal today', (r) =>
      r.trendStartScore != null ? `<span class="badge badge-up">Trend start ${fmt(r.trendStartScore)}</span>`
      : r.trendEndScore != null ? `<span class="badge badge-down">Trend end ${fmt(r.trendEndScore)}</span>` : '<span class="muted">–</span>'],
  ],
};

function rowsFor(tab) {
  let rows = tab === 'watchlist' ? state.snap?.watchlist?.items || [] : state.snap?.[tab] || [];
  if (state.q) {
    const q = state.q.toLowerCase();
    rows = rows.filter((r) => r.ticker.toLowerCase().includes(q) || (r.name || '').toLowerCase().includes(q));
  }
  const sort = state.sort[tab];
  if (sort) {
    rows = [...rows].sort((a, b) => {
      const x = a[sort.key], y = b[sort.key];
      if (x == null) return 1; if (y == null) return -1;
      return (typeof x === 'number' ? x - y : String(x).localeCompare(String(y))) * sort.dir;
    });
  }
  return rows;
}

// ---------- stocks to watch ----------
const TAG_BADGES = {
  watchlist: '<span class="badge">⭐ Watchlist</span>',
  trendStart: '<span class="badge badge-up">Trend start</span>',
  trendEnd: '<span class="badge badge-down">Trend end</span>',
};

function renderNews() {
  const n = state.news;
  if (!n) {
    $('#meta').textContent = '';
    $('#view').innerHTML = '<div class="empty">No "Stocks to Watch" list saved for this date yet. Use <b>Sync stocks to watch</b> to fetch it.</div>';
    return;
  }
  $('#meta').innerHTML = `<b>${esc(n.title || 'Stocks to Watch')}</b>` +
    (n.publishedAt ? ` · published ${when(n.publishedAt)}` : '') +
    (n.scoresError ? ` · <span class="down">Scores: ${esc(n.scoresError)}</span>` : '');
  const q = state.q.toLowerCase();
  const match = (i) => !q || [i.company, i.ticker, ...i.text].some((t) => (t || '').toLowerCase().includes(q));
  const key = state.newsSort;
  const order = (items) => (key ? [...items].sort((a, b) => (b[key] ?? -1) - (a[key] ?? -1)) : items);
  const mtCls = (v) => (v >= 7 ? 'up' : v <= 4 ? 'down' : '');
  const scores = (i) => (i.ticker ? ` · ${chart(i.ticker)}` : '') +
    (i.trendScore != null ? `<span class="score">Trend Score <b class="${mtCls(i.trendScore)}">${fmt(i.trendScore)}</b></span>` : '') +
    (i.stockScore != null ? `<span class="score">Stock Score <b>${fmt(i.stockScore, 1)}</b></span>` : '');
  const badges = (i) => (i.tags || []).map((t) => TAG_BADGES[t]).join('');
  const tools = `<div class="news-tools"><label class="field">Order <select id="news-sort">${[['', 'As in the article'], ['trendScore', 'Trend Score (high → low)'], ['stockScore', 'Stock Score (high → low)']]
    .map(([v, l]) => `<option value="${v}"${v === key ? ' selected' : ''}>${l}</option>`).join('')}</select></label>
    <span class="muted">Trend Score: green ≥ 7, red ≤ 4</span></div>`;
  const html = n.sections.map((s) => {
    const items = order(s.items.filter(match));
    if (!items.length && q) return '';
    const withText = items.filter((i) => i.text.length);
    const bare = items.filter((i) => !i.text.length);
    return `<section class="news-sec"><h2>${esc(s.name)} <span class="count">${items.length}</span></h2>` +
      (s.note.length ? `<p class="muted">${s.note.map(esc).join('<br>')}</p>` : '') +
      withText.map((i) => `<details class="news-item"><summary><b>${esc(i.company)}</b>${scores(i)}${badges(i)}` +
        `<span class="preview">${esc(i.text[0].slice(0, 170))}${i.text[0].length > 170 || i.text.length > 1 ? '…' : ''}</span></summary>` +
        `${i.text.map((p) => `<p>${esc(p)}</p>`).join('')}</details>`).join('') +
      (bare.length ? `<div class="chips">${bare.map((i) => `<span class="chip">${esc(i.company)}${scores(i)}${badges(i)}</span>`).join('')}</div>` : '') +
      '</section>';
  }).join('');
  $('#view').innerHTML = tools + (html || '<div class="empty">No matches.</div>');
}

// ---------- login log (admin) ----------
async function renderLogins() {
  $('#meta').innerHTML = `Who signed in to the dashboard, newest first. <button type="button" class="btn small" id="logins-refresh">Refresh</button>`;
  if (!state.backend) {
    $('#view').innerHTML = '<div class="empty">The login log needs the online setup (SYNC_TOKEN secret) or the local server.</div>';
    return;
  }
  if (!state.logins) {
    $('#view').innerHTML = '<div class="empty">Loading…</div>';
    try { state.logins = await state.backend.logins(); } catch (e) { $('#view').innerHTML = `<div class="empty">Could not load the login log: ${esc(e.message)}</div>`; return; }
    if (state.tab !== 'logins') return;
  }
  const q = state.q.toLowerCase();
  const rows = state.logins.filter((l) => !q || `${l.user} ${l.device} ${l.event}`.toLowerCase().includes(q));
  $('#view').innerHTML = rows.length
    ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>User</th><th>Event</th><th>Device</th></tr></thead><tbody>${rows
      .map((l) => `<tr><td>${esc(when(l.at))}</td><td><b>${esc(l.user)}</b></td><td>${esc(l.event)}</td><td class="muted">${esc(l.device)}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="empty">No sign-ins recorded yet.</div>';
}

// ---------- main render ----------
function render() {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === state.tab));
  const s = state.snap;
  $('#c-trendStarts').textContent = s?.trendStarts.length ?? '';
  $('#c-trendEnds').textContent = s?.trendEnds.length ?? '';
  $('#c-watchlist').textContent = s?.watchlist?.items?.length ?? '';
  $('#c-alerts').textContent = s?.alerts?.length || '';
  $('#c-news').textContent = state.news ? state.news.sections.reduce((n, x) => n + x.items.length, 0) : '';

  if (state.tab === 'logins') return renderLogins();
  if (state.tab === 'news') return renderNews();
  if (!s) {
    $('#meta').textContent = '';
    $('#view').innerHTML = '<div class="empty">No trend data for this date yet. Use <b>Sync trends</b> to fetch it.</div>';
    return;
  }
  const wlNote = s.watchlist?.error ? ` · <span class="down">Watchlist: ${esc(s.watchlist.error)}</span>` : '';
  const olderNote = s.date !== state.date ? ` · <b>no snapshot on ${esc(state.date)} yet, showing ${esc(s.date)}</b>` : '';
  $('#meta').innerHTML = `Snapshot ${esc(s.date)} · updated ${when(s.fetchedAt)}` +
    (state.prev ? ` · NEW = not in the ${esc(state.prev.date)} list` : '') + olderNote + wlNote;

  if (state.tab === 'alerts') {
    const a = s.alerts || [];
    $('#view').innerHTML = a.length
      ? `<ul class="alerts">${a.map((x) => `<li>${esc(x.text)}</li>`).join('')}</ul>`
      : '<div class="empty">No alerts on this date.</div>';
    return;
  }
  const cols = COLUMNS[state.tab === 'watchlist' ? 'watchlist' : 'trend'];
  const rows = rowsFor(state.tab);
  const prevList = state.tab === 'watchlist' ? state.prev?.watchlist?.items : state.prev?.[state.tab];
  const prevSet = new Set((prevList || []).map((r) => r.ticker));
  const sort = state.sort[state.tab];
  if (!rows.length) {
    $('#view').innerHTML = `<div class="empty">${state.tab === 'watchlist' ? 'Watchlist is empty. Add tickers in config.json.' : 'No stocks.'}</div>`;
    return;
  }
  $('#view').innerHTML = `<div class="table-wrap"><table><thead><tr><th class="num">#</th>${cols
    .map(([k, label, , cls]) => `<th data-key="${k}" class="${cls || ''}">${label}${sort?.key === k ? (sort.dir > 0 ? ' ▲' : ' ▼') : ''}</th>`)
    .join('')}</tr></thead><tbody>${rows
    .map((r, i) => `<tr><td class="num muted">${i + 1}</td>${cols
      .map(([, , f, cls]) => `<td class="${cls || ''}">${f(r, state.prev && !prevSet.has(r.ticker))}</td>`).join('')}</tr>`)
    .join('')}</tbody></table></div>`;
}

async function selectDate(date) {
  state.date = date;
  // Trend tabs show that date's snapshot, or the latest one before it (the trend lists update around 6 PM)
  const snapDate = state.snapDates.find((d) => d <= date);
  state.snap = snapDate ? await load(`${snapDate}.json`) : null;
  const prevDate = snapDate ? state.snapDates.find((d) => d < snapDate) : null;
  state.prev = prevDate ? await load(`${prevDate}.json`).catch(() => null) : null;
  state.news = state.newsDates.includes(date) ? await load(`news-${date}.json`).catch(() => null) : null;
  render();
}

async function loadIndex() {
  const res = await fetch('data/index.json', { cache: 'no-store' });
  return res.ok ? res.json() : { dates: [] };
}

async function refreshData(keepDate) {
  const index = await loadIndex();
  state.index = index;
  state.snapDates = [...(index.dates || [])].sort().reverse();
  state.newsDates = index.newsDates || [];
  state.dates = [...new Set([...state.snapDates, ...state.newsDates])].sort().reverse();
  if (!state.dates.length) {
    $('#date').innerHTML = '';
    $('#view').innerHTML = '<div class="empty">No data yet. Use the <b>Sync all</b> button to fetch it.</div>';
    return;
  }
  const date = keepDate && state.dates.includes(keepDate) && keepDate !== state.dates[1] ? keepDate : state.dates[0];
  $('#date').innerHTML = state.dates.map((d) => `<option${d === date ? ' selected' : ''}>${d}</option>`).join('');
  await selectDate(date);
}

// ---------- sync buttons ----------
function setStatus(kind, html) {
  const el = $('#sync-status');
  el.hidden = !html;
  el.className = `sync-status ${kind || ''}`;
  el.innerHTML = (kind === 'busy' ? '<span class="spinner"></span>' : '') + `<span>${html || ''}</span>`;
}
async function runSync(job) {
  const buttons = document.querySelectorAll('#sync button');
  buttons.forEach((b) => { b.disabled = true; });
  const before = state.index?.updatedAt;
  const label = { trends: 'trends and watchlist', news: 'stocks to watch', all: 'all data' }[job];
  try {
    setStatus('busy', `Syncing ${label}…`);
    await state.backend.sync(job, (msg) => setStatus('busy', `Syncing ${label}: ${esc(msg)}`));
    if (state.backend.name === 'github') {
      // The run publishes the new data to the website; wait until it is live
      setStatus('busy', `Syncing ${label}: publishing to the website…`);
      for (let i = 0; i < 24 && (await loadIndex().catch(() => ({}))).updatedAt === before; i++) await sleep(10000);
    }
    await refreshData(state.date);
    setStatus('ok', `✓ ${label[0].toUpperCase() + label.slice(1)} synced at ${new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' })}.`);
    setTimeout(() => { if ($('#sync-status').classList.contains('ok')) setStatus('', ''); }, 8000);
  } catch (e) {
    setStatus('err', `Sync failed: ${esc(e.message)}`);
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
}

// ---------- events ----------
$('#tabs').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (b) { state.tab = b.dataset.tab; location.hash = state.tab; render(); }
});
$('#view').addEventListener('click', (e) => {
  const th = e.target.closest('th[data-key]');
  if (!th) return;
  const cur = state.sort[state.tab];
  state.sort[state.tab] = { key: th.dataset.key, dir: cur?.key === th.dataset.key ? -cur.dir : -1 };
  render();
});
$('#meta').addEventListener('click', (e) => {
  if (e.target.id === 'logins-refresh') { state.logins = null; render(); }
});
$('#view').addEventListener('change', (e) => {
  if (e.target.id === 'news-sort') { state.newsSort = e.target.value; render(); }
});
$('#sync').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-sync]');
  if (b && state.backend) runSync(b.dataset.sync);
});
$('#search').addEventListener('input', (e) => { state.q = e.target.value.trim(); render(); });
$('#date').addEventListener('change', (e) => selectDate(e.target.value));
$('#logout').addEventListener('click', () => {
  sessionStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(SESSION_KEY);
  location.reload();
});

// ---------- start-up ----------
async function enterApp(session, event) {
  if (session) {
    await useDataKey(session.k);
    state.app = await load('app.json').catch(() => null); // also proves the key still works
    if (!state.app) throw new Error('session expired');
    state.user = session.user;
    state.role = session.role;
    $('#whoami').innerHTML = `Signed in as <b>${esc(state.user)}</b>${state.role === 'admin' ? '<span class="role">Admin</span>' : ''}`;
    $('#logout').hidden = false;
    $('#tab-logins').hidden = state.role !== 'admin';
  }
  if (state.tab === 'logins' && state.role !== 'admin') state.tab = 'trendStarts';
  $('#boot').hidden = true;
  $('#login').hidden = true;
  $('#app').hidden = false;
  state.backend = await detectBackend();
  $('#sync').hidden = !state.backend;
  if (session && event && state.backend) state.backend.log({ user: state.user, event, device: deviceName() }).catch((e) => console.warn('login log:', e.message));
  await refreshData();
}

function showLogin(index) {
  $('#boot').hidden = true;
  $('#app').hidden = true;
  $('#login').hidden = false;
  $('#username').focus();
  $('#login').onsubmit = async (e) => {
    e.preventDefault();
    const btn = $('#login button[type=submit]');
    btn.disabled = true;
    $('#login-error').textContent = '';
    try {
      const s = await unlock(index, $('#username').value, $('#password').value);
      if (!s) { $('#login-error').textContent = 'Wrong username or password.'; return; }
      $('#password').value = '';
      ($('#remember').checked ? localStorage : sessionStorage).setItem(SESSION_KEY, JSON.stringify(s));
      sessionStorage.setItem('stockDashVisitLogged', '1');
      await enterApp(s, 'signed in');
    } catch (err) {
      $('#login-error').textContent = `Could not sign in: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

(async () => {
  const hash = location.hash.slice(1);
  if (TABS.includes(hash)) state.tab = hash;
  const index = await loadIndex().catch(() => ({ dates: [] }));
  if (!index.users) return enterApp(null); // no users configured: open dashboard
  const saved = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
  if (saved) {
    try {
      // A remembered sign-in is logged once per browser session as a "returning visit"
      const first = !sessionStorage.getItem('stockDashVisitLogged');
      sessionStorage.setItem('stockDashVisitLogged', '1');
      return await enterApp(JSON.parse(saved), first ? 'returning visit' : null);
    } catch {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(SESSION_KEY);
    }
  }
  showLogin(index);
})();
