// maid gui. Plain JavaScript, no build step, no dependencies.
// Rule for every line below: text that came from a run (names, strings, disassembly, claims) is
// only ever put in the page with textContent. Nothing here builds HTML from a string.
'use strict';

const view = document.getElementById('view');
const nav = document.getElementById('nav');
let timer = null;        // the board's refresh timer
let drawn = 0;           // bumps on every route change, so a slow reply cannot draw over a newer view

// ---- token and theme ---------------------------------------------------------------------------
(function takeToken() {
  const m = /^#t=([A-Za-z0-9_-]+)$/.exec(location.hash);
  if (m) {
    sessionStorage.setItem('maid-token', m[1]);
    history.replaceState(null, '', location.pathname + '#/');
  }
})();
const THEMES = ['light', 'dark', 'amoled'];
const themeSel = document.getElementById('theme');
function setTheme(t) {
  if (!THEMES.includes(t)) t = 'light';
  document.documentElement.dataset.theme = t;
  themeSel.value = t;
  try { localStorage.setItem('maid-theme', t); } catch (e) { /* private mode */ }
}
let savedTheme = null;
try { savedTheme = localStorage.getItem('maid-theme'); } catch (e) { /* private mode */ }
setTheme(savedTheme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
themeSel.addEventListener('change', () => setTheme(themeSel.value));

// ---- helpers -----------------------------------------------------------------------------------
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    e.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return e;
}
async function api(path, opts) {
  const headers = { 'X-Maid-Token': sessionStorage.getItem('maid-token') || '' };
  if (opts && opts.body) headers['Content-Type'] = 'application/json';
  const r = await fetch('/api/' + path, { ...(opts || {}), headers, cache: 'no-store' });
  let data = null;
  try { data = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw new Error((data && data.error) || ('request failed (' + r.status + ')'));
  return data;
}
const hex = (n) => (typeof n === 'number' ? '0x' + n.toString(16) : '');
const baseName = (p) => String(p || '').split(/[\\/]/).pop() || String(p || '');
const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : '');
const kv = (k, v, mono) => el('div', { class: 'kv' }, el('b', { text: k }), el('span', { class: (mono ? 'mono ' : '') + 'wrap', text: v }));
const ORDER = ['verified', 'interpreted', 'partly interpreted', 'accounted for', 'unresolved'];
const SCLASS = { 'verified': 's-verified', 'interpreted': 's-interpreted', 'partly interpreted': 's-partly', 'accounted for': 's-accounted', 'unresolved': 's-unresolved' };
function statusBar(counts, thin) {
  const total = ORDER.reduce((a, k) => a + (counts[k] || 0), 0);
  const label = ORDER.filter((k) => counts[k]).map((k) => counts[k] + ' ' + k).join(', ') || 'nothing yet';
  const bar = el('div', { class: 'bar' + (thin ? ' thin' : ''), role: 'img', 'aria-label': label });
  for (const k of ORDER) {
    if (!counts[k]) continue;
    const s = el('span', { class: SCLASS[k] });
    s.style.width = (100 * counts[k] / total) + '%';   // CSSOM, which the page's policy allows
    bar.append(s);
  }
  return bar;
}
const readCount = (c) => (c['verified'] || 0) + (c['interpreted'] || 0) + (c['partly interpreted'] || 0);
const totalCount = (c) => ORDER.reduce((a, k) => a + (c[k] || 0), 0);
function sev(status, text) {
  const cls = status === 'complete' ? 'done' : status === 'running' ? 'run' : (status === 'stalled' || status === 'error') ? 'bad' : '';
  return el('span', { class: 'sev ' + cls, text });
}
function fail(e) {
  view.replaceChildren(el('div', { class: 'tile col' }, el('h2', { text: 'Something went wrong' }), el('p', { class: 'err', text: e.message }),
    el('p', { class: 'muted', text: 'If the token is missing, open the address that `maid gui` printed in the terminal.' })));
}
function setNav(items, current) {
  nav.replaceChildren(...items.map(([label, href]) => el('a', { href, text: label, 'aria-current': label === current ? 'page' : null })));
}

// ---- runs --------------------------------------------------------------------------------------
async function showRuns(my) {
  setNav([['Runs', '#/']], 'Runs');
  const data = await api('runs');
  if (my !== drawn) return;
  const msg = el('div', { class: 'small', role: 'status' });
  const input = el('input', { type: 'text', id: 'runpath', placeholder: '~/maid-out or /path/to/maid.db', autocomplete: 'off', spellcheck: 'false' });
  const add = async () => {
    msg.className = 'small'; msg.textContent = '';
    try {
      const r = await api('runs', { method: 'POST', body: JSON.stringify({ path: input.value }) });
      location.hash = '#/run/' + r.id;
    } catch (e) { msg.className = 'small err'; msg.textContent = e.message; }
  };
  input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') add(); });
  const side = el('aside', { class: 'tile side' },
    el('h2', { text: 'Open a run' }),
    el('label', { for: 'runpath', class: 'small muted', text: 'Folder of a run, or its maid.db' }),
    input, el('button', { class: 'btn pri', text: 'Open', on: { click: add } }), msg,
    el('h2', { text: 'Start a run' }),
    el('div', { class: 'small muted', text: 'For now a run is started in a terminal, then watched and read here:' }),
    el('div', { class: 'mono wrap', text: 'maid run FILE --out DIR' }),
    el('div', { class: 'small muted', text: 'maid only reads the file. It never runs a program unless you have trusted that exact file and turned the risky switch off.' }));
  const table = el('div', { class: 'table' },
    el('div', { class: 'tr head' }, ...['File', 'Last change', 'Model', 'Status', 'SHA256'].map((t) => el('span', { text: t }))));
  for (const r of data.runs) {
    if (r.error) {
      table.append(el('div', { class: 'tr' }, el('span', { class: 'wrap mono', text: r.path }), el('span', { text: when(r.mtime) }),
        el('span', { class: 'err wrap', text: r.error }), sev('error', 'Unreadable'), el('span')));
      continue;
    }
    const f = r.functions || {};
    const txt = r.status === 'complete' ? readCount(f) + '/' + totalCount(f) + ' read' : (r.status || 'unknown');
    table.append(el('a', { class: 'tr', href: '#/run/' + r.id + (r.status === 'complete' ? '' : '/board') },
      el('span', {}, el('div', { class: 'wrap', text: baseName(r.target) }), statusBar(f, true)),
      el('span', { text: when(r.mtime) }), el('span', { class: 'wrap', text: r.model || '' }), sev(r.status, txt),
      el('span', { class: 'mono muted', text: (r.sha256 || '').slice(0, 10) + '…' })));
  }
  if (!data.runs.length) table.append(el('div', { class: 'empty', text: 'No runs yet. Runs under ' + data.home + ' appear here, and any run you open by path.' }));
  view.replaceChildren(side, el('section', { class: 'col' }, el('div', { class: 'tile scrollx' }, table)));
}

// ---- report ------------------------------------------------------------------------------------
function runTabs(id, current) {
  return el('div', { class: 'tabs' },
    ...[['Overview', 'claims and evidence', '#/run/' + id], ['Board', 'tasks and agents', '#/run/' + id + '/board']].map(([n, s, h]) =>
      el('a', { href: h, 'aria-current': n === current ? 'page' : null }, el('b', { text: n }), el('span', { text: s }))));
}
function claimGrade(c, struck) {
  if (struck) return ['g-bad', 'struck by ' + (c.struck_by || (c.judge_reason ? 'judge' : 'review'))];
  if (c.check && c.check.result === 'proved') return ['g-ver', 'proved by ' + (c.check.by || 'check')];
  if (c.verdict === 'right' || (c.analyst && c.analyst.verdict === 'right')) return ['g-ver', 'you marked it right'];
  if (c.by === 'rules') return ['', 'rules fact'];
  if (c.by === 'analyst') return ['g-ver', 'your correction'];
  return ['g-int', c.judge === 'unjudged' ? 'model, not judged' : 'model, passed review'];
}
async function showReport(my, id, taskId) {
  setNav([['Runs', '#/'], ['Report', '#/run/' + id]], 'Report');
  const d = await api('runs/' + encodeURIComponent(id));
  if (my !== drawn) return;
  const f = d.knowledge.functions;
  const cg = d.callgraph || {};
  const kept = d.tasks.reduce((a, t) => a + t.claims, 0), struck = d.tasks.reduce((a, t) => a + t.struck, 0);
  const side = el('aside', { class: 'tile side' },
    el('a', { class: 'btn pri', href: '#/run/' + id + '/board', text: 'Task board' }),
    el('button', { class: 'btn', text: 'Copy run path', on: { click: (ev) => navigator.clipboard.writeText(d.path).then(() => { ev.target.textContent = 'Copied'; }) } }),
    el('h2', { text: 'Run' }),
    kv('Model', d.model || 'unknown'), kv('Status', d.status || 'unknown'), kv('Mode', d.dynamic || 'static only'),
    d.stall_reason ? el('div', { class: 'why', text: d.stall_reason }) : null,
    d.limits ? el('div', { class: 'small muted', text: d.limits }) : null);
  const general = el('div', { class: 'tile general' },
    el('div', { class: 'stack' }, el('h2', { text: 'General' }),
      kv('Target', baseName(d.binary.path)), kv('Path', d.binary.path || '', true), kv('SHA256', d.binary.sha256 || '', true),
      kv('Calls', cg.sites ? (cg.unresolved || 0) + ' of ' + cg.sites + ' call targets unresolved' : 'no call sites recorded'),
      kv('Claims', kept + ' kept, ' + struck + ' struck')),
    el('div', { class: 'score' }, el('div', { text: 'Functions read' }),
      el('div', {}, el('span', { class: 'big', text: String(readCount(f)) }), el('sup', { text: '/' + totalCount(f) })),
      statusBar(f), el('div', { class: 'legend' }, ...ORDER.filter((k) => f[k]).map((k) => el('span', { text: f[k] + ' ' + k })))));

  // the task list: functions first, then everything else, filtered by a search box and a status
  const state = { q: '', st: '', shown: 150 };
  const list = el('div', { class: 'fns' });
  const claimsTile = el('div', { class: 'tile stack' });
  const label = (t) => t.name || (t.kind + ' ' + t.key);
  const drawList = () => {
    const q = state.q.toLowerCase();
    const hits = d.tasks.filter((t) => (!state.st || t.grade === state.st) && (!q || (label(t) + ' ' + t.key + ' ' + t.kind).toLowerCase().includes(q)));
    hits.sort((a, b) => (a.kind === 'func' ? 0 : 1) - (b.kind === 'func' ? 0 : 1));
    list.replaceChildren(...hits.slice(0, state.shown).map((t) => el('button', { class: 'fn', 'aria-pressed': String(t.id === taskId), on: { click: () => { location.hash = '#/run/' + id + '/task/' + t.id; } } },
      el('span', { class: 'dot ' + (SCLASS[t.grade] || 's-unresolved'), 'aria-hidden': 'true' }), el('span', { class: 'mono', text: label(t) }),
      el('span', { class: 'small muted', text: t.grade + (t.claims ? ' · ' + t.claims : '') }))));
    if (hits.length > state.shown) list.append(el('button', { class: 'btn', text: 'Show ' + Math.min(150, hits.length - state.shown) + ' more of ' + hits.length, on: { click: () => { state.shown += 150; drawList(); } } }));
    if (!hits.length) list.append(el('span', { class: 'empty', text: 'Nothing matches.' }));
  };
  const search = el('input', { type: 'search', placeholder: 'Filter by name or address', 'aria-label': 'Filter tasks', on: { input: (ev) => { state.q = ev.target.value; state.shown = 150; drawList(); } } });
  const stSel = el('select', { 'aria-label': 'Filter by status', on: { change: (ev) => { state.st = ev.target.value; drawList(); } } },
    el('option', { value: '', text: 'Every status' }), ...ORDER.map((k) => el('option', { value: k, text: k })));
  drawList();
  view.replaceChildren(side, el('section', { class: 'col' }, runTabs(id, 'Overview'), general,
    el('div', { class: 'tile stack' }, el('div', { class: 'row between' }, el('h2', { text: 'Functions and tasks' }), el('div', { class: 'row' }, search, stSel)), list),
    claimsTile));
  if (taskId === null) {
    const first = d.tasks.find((t) => t.kind === 'func' && t.claims && (t.grade === 'interpreted' || t.grade === 'verified')) ||
      d.tasks.find((t) => t.kind === 'func' && t.claims) || d.tasks.find((t) => t.claims);
    if (first) taskId = first.id; else { claimsTile.append(el('div', { class: 'empty', text: 'No claims yet.' })); return; }
    drawList();
  }
  await drawTask(my, id, taskId, claimsTile);
}
async function drawTask(my, id, taskId, tile) {
  const t = await api('runs/' + encodeURIComponent(id) + '/tasks/' + taskId);
  if (my !== drawn) return;
  let showStruck = true, open = null;
  const body = el('div', { class: 'stack' });
  const draw = () => {
    const rows = [...t.claims.map((c) => [c, false]), ...(showStruck ? t.disputed.map((c) => [c, true]) : [])];
    body.replaceChildren(...rows.map(([c, struck], i) => {
      const [g, pill] = claimGrade(c, struck);
      const isOpen = open === i;
      const box = el('div', { class: 'claim ' + g + (struck ? ' struck' : '') },
        el('button', { 'aria-expanded': String(isOpen), on: { click: () => { open = isOpen ? null : i; draw(); } } },
          el('span', { text: c.claim }), el('span', { class: 'pill', text: pill })));
      if (isOpen) box.append(claimDetail(my, id, c, struck));
      return box;
    }));
    if (!rows.length) {
      body.append(el('div', { class: 'empty', text: t.blocked_reason ? 'Blocked: ' + t.blocked_reason
        : t.state !== 'done' ? 'This task is not finished (' + t.state + ').' : 'No claims were kept for this task.' }));
    }
  };
  const toggle = el('input', { type: 'checkbox', checked: true, on: { change: (ev) => { showStruck = ev.target.checked; open = null; draw(); } } });
  tile.replaceChildren(el('div', { class: 'row between' },
    el('h2', {}, 'Claims in ', el('span', { class: 'mono', text: t.name || (t.kind + ' ' + t.key) })),
    el('label', { class: 'row small' }, toggle, 'Show struck claims (' + t.disputed.length + ')')),
    el('div', { class: 'small muted', text: [t.kind, t.lo !== null ? hex(t.lo) + ' to ' + hex(t.hi) : '', t.grade, 'attempt ' + t.attempts].filter(Boolean).join(' · ') }), body);
  draw();
}
function claimDetail(my, id, c, struck) {
  const code = el('pre', { class: 'code mono', tabindex: '0', 'aria-label': 'Evidence text' });
  const note = el('div', { class: 'small muted' });
  const cites = c.cites || [];
  const buttons = [];
  const load = async (ci, btn) => {
    buttons.forEach((b) => b.setAttribute('aria-pressed', String(b === btn)));
    code.replaceChildren(el('div', { text: 'Loading ' + ci.ev + '…' }));
    try {
      const rec = await api('runs/' + encodeURIComponent(id) + '/evidence/' + encodeURIComponent(ci.ev));
      if (my !== drawn) return;
      const wanted = cites.filter((x) => x.ev === ci.ev);
      let first = null;
      code.replaceChildren(...rec.text.split('\n').map((line) => {
        const hit = wanted.some((x) => (x.quote && line.includes(x.quote.trim())) || (x.addr && line.trimStart().startsWith(x.addr + ':')));
        const row = el('div', { class: hit ? 'hl' : null, text: line || ' ' });
        if (hit && !first) first = row;
        return row;
      }));
      if (first) code.scrollTop = Math.max(0, first.offsetTop - code.offsetTop - 60);
      note.textContent = rec.tool + ' ' + rec.version + (rec.lo !== null ? ' · ' + hex(rec.lo) + ' to ' + hex(rec.hi) : '') +
        (rec.intact ? '' : ' · WARNING: this record no longer matches its ID') + (rec.truncated ? ' · cut for length' : '') +
        '. Highlighted lines are the ones this claim cites. Text from the analysed file is shown as plain text only.';
    } catch (e) { code.replaceChildren(el('div', { class: 'err', text: e.message })); }
  };
  const citeRows = cites.map((ci) => {
    const b = el('button', { class: 'mono', 'aria-pressed': 'false', text: ci.ev });
    b.addEventListener('click', () => load(ci, b));
    buttons.push(b);
    return el('div', { class: 'cite' }, b, el('span', { class: 'mono wrap', text: ci.quote || '' }));
  });
  if (cites.length) load(cites[0], buttons[0]); else code.append(el('div', { text: 'This claim cites nothing.' }));
  return el('div', { class: 'detail' },
    el('div', { class: 'row' }, el('span', { class: 'chip tag', text: c.kind || 'claim' }), el('span', { class: 'chip tag', text: 'by ' + (c.by || 'model') }),
      el('span', { class: 'chip tag', text: (c.confidence || '?') + ' confidence' }), c.id ? el('span', { class: 'chip mono', text: c.id }) : null),
    struck && c.judge_reason ? el('div', { class: 'why', text: 'Judge: ' + c.judge_reason }) : null,
    c.check && c.check.result ? el('div', { class: 'small', text: 'Check (' + (c.check.by || 'computed') + '): ' + c.check.result }) : null,
    ...citeRows, code, note,
    c.id ? el('div', { class: 'small muted', text: 'To record your verdict today: maid feedback mark ' + c.id + ' right|wrong --db <run>. Buttons for this come next.' }) : null);
}

// ---- board -------------------------------------------------------------------------------------
const LANE = { backlog: 'Backlog', in_progress: 'In progress', review: 'Review', done: 'Done', blocked: 'Blocked' };
async function showBoard(my, id) {
  setNav([['Runs', '#/'], ['Report', '#/run/' + id]], 'Report');
  let sel = null;
  const head = el('div', { class: 'tile row between' });
  const lanes = el('div', { class: 'board' });
  const agents = el('div', { class: 'tile stack' });
  const thread = el('div', { class: 'tile stack' }, el('h2', { text: 'Thread' }), el('div', { class: 'empty', text: 'Pick a task to read its thread.' }));
  const log = el('div', { class: 'tile stack' });
  view.replaceChildren(el('section', { class: 'col' }, runTabs(id, 'Board'), head, el('div', { class: 'scrollx' }, lanes), log),
    el('aside', { class: 'side' }, agents, thread));
  const pick = async (taskId) => {
    sel = taskId;
    try {
      const t = await api('runs/' + encodeURIComponent(id) + '/tasks/' + taskId);
      if (my !== drawn) return;
      thread.replaceChildren(el('div', { class: 'row between' }, el('h2', { text: 'Thread' }), el('span', { class: 'mono', text: t.name || (t.kind + ' ' + t.key) })),
        ...t.thread.slice(-30).map((m) => el('div', { class: 'msg' }, el('b', { class: 'small', text: m.author + ' · ' + m.kind }),
          el('pre', { class: 'mono', text: typeof m.body === 'string' ? m.body : JSON.stringify(m.body, null, 1).slice(0, 4000) }))),
        el('a', { class: 'btn', href: '#/run/' + id + '/task/' + taskId, text: 'Open its claims' }));
    } catch (e) { thread.replaceChildren(el('h2', { text: 'Thread' }), el('div', { class: 'err', text: e.message })); }
    refresh();
  };
  const refresh = async () => {
    let b;
    try { b = await api('runs/' + encodeURIComponent(id) + '/board'); } catch (e) { if (my === drawn) head.replaceChildren(el('span', { class: 'err', text: e.message })); return; }
    if (my !== drawn) return;
    const total = b.states.reduce((a, s) => a + b.counts[s], 0);
    head.replaceChildren(el('div', {}, el('h1', { text: (b.status === 'complete' ? 'Dissected ' : 'Dissecting ') + baseName(b.target) }),
      el('div', { class: 'small muted', text: (b.model || 'unknown model') + (b.stall_reason ? ' · ' + b.stall_reason : '') })),
      el('div', { class: 'row' }, el('span', { text: b.counts.done + ' of ' + total + ' tasks done' }), sev(b.status, b.status || 'unknown'),
        el('a', { class: 'btn pri', href: '#/run/' + id, text: b.status === 'complete' ? 'Report' : 'Report so far' })));
    lanes.replaceChildren(...b.states.map((s) => el('div', { class: 'lane' },
      el('div', { class: 'row between' }, el('h3', { text: LANE[s] || s }), el('span', { class: 'chip', text: String(b.counts[s]) })),
      ...b.columns[s].slice(0, 12).map((k) => el('button', { class: 'card', 'aria-pressed': String(k.id === sel), on: { click: () => pick(k.id) } },
        el('span', { class: 'mono wrap', text: k.name || k.key }), el('span', { class: 'small muted', text: k.kind + ' · ' + (k.reviewer || k.owner || 'unassigned') }))),
      b.counts[s] > 12 ? el('span', { class: 'small muted', text: (b.counts[s] - 12) + ' more' }) : null)));
    agents.replaceChildren(el('h2', { text: 'Agents' }), ...(b.workers.length ? b.workers.map((w) => el('div', { class: 'kv small' }, el('b', { text: w.name }),
      el('span', { class: 'mono wrap', text: (w.state === 'review' ? 'reviewing ' : '') + w.kind + ' ' + w.key }))) : [el('div', { class: 'empty', text: 'No agent holds a task right now.' })]));
    log.replaceChildren(el('h2', { text: 'Log' }), ...b.log.slice(0, 15).map((r) => el('div', { class: 'mono small wrap' + (r.dst === 'blocked' ? ' err' : ' muted'),
      text: new Date(r.ts * 1000).toLocaleTimeString() + ' ' + r.actor + ': task ' + r.task_id + ' ' + r.frm + ' to ' + r.dst + (r.note ? ' (' + String(r.note).slice(0, 160) + ')' : '') })));
    clearTimeout(timer);
    if (b.status !== 'complete') timer = setTimeout(refresh, 2500);
  };
  await refresh();
}

// ---- router ------------------------------------------------------------------------------------
async function route() {
  const my = ++drawn;
  clearTimeout(timer);
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  try {
    if (parts[0] === 'run' && parts[1] && parts[2] === 'board') await showBoard(my, parts[1]);
    else if (parts[0] === 'run' && parts[1] && parts[2] === 'task' && /^\d+$/.test(parts[3] || '')) await showReport(my, parts[1], Number(parts[3]));
    else if (parts[0] === 'run' && parts[1]) await showReport(my, parts[1], null);
    else await showRuns(my);
  } catch (e) { if (my === drawn) fail(e); }
}
window.addEventListener('hashchange', route);
route();
