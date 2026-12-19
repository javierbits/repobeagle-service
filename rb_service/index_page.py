"""Public catalog index page, styled after the standalone RepoBeagle index."""

HEADERS = """/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  X-Frame-Options: DENY
  Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'
  Cache-Control: public, max-age=0, must-revalidate
/og.png
  Cache-Control: public, max-age=86400
"""

INDEX = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RepoBeagle index: repository and model verdicts</title>
<meta name="description" content="Check exact revisions, requested actions, coverage and freshness before using a repository or model. A scan is evidence, not proof of safety.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="RepoBeagle">
<meta property="og:title" content="RepoBeagle index">
<meta property="og:description" content="Continuous security evidence for untrusted repositories and model weights.">
<meta property="og:image" content="/og.png">
<style>
:root { color-scheme: light dark; --fg: #1f2328; --muted: #59636e; --bg: #ffffff;
  --surface: #f6f8fa; --border: #d1d9e0; --accent: #0969da; --green: #1a7f37;
  --yellow: #9a6700; --red: #cf222e; --radius: 10px; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6edf3; --muted: #9198a1;
  --bg: #0d1117; --surface: #161b22; --border: #30363d; --accent: #4493f8;
  --green: #3fb950; --yellow: #d29922; --red: #f85149; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font-family: ui-sans-serif, system-ui, sans-serif; line-height: 1.5; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header { display: flex; gap: 1rem; align-items: center; max-width: 72rem;
  margin: 2rem auto 0; padding: 0 1.25rem; }
.logo { width: 64px; height: 64px; border-radius: var(--radius); background: #000; flex: none; }
h1 { margin: 0; font-size: 1.55rem; letter-spacing: -.02em; }
h2 { font-size: 1.15rem; margin: 1.5rem 0 .5rem; }
h3 { font-size: .92rem; margin: 0 0 .4rem; color: var(--muted); }
.tag { margin: .15rem 0 0; color: var(--muted); font-size: .92rem; }
header .actions { margin-left: auto; display: flex; align-items: center; }
.install-btn { display: inline-flex; align-items: center; gap: .45rem; padding: .55rem 1rem;
  border-radius: 999px; font-weight: 650; font-size: .92rem; color: #061018; text-decoration: none;
  background: linear-gradient(135deg, #19d7c8, #7cfff5); border: 1px solid rgba(25, 215, 200, .9);
  box-shadow: 0 0 18px rgba(25, 215, 200, .3); }
.install-btn:hover { text-decoration: none; filter: brightness(1.06); }
.install-btn svg { width: 16px; height: 16px; flex: none; }
.install { max-width: 72rem; margin: 1.25rem auto 0; padding: 0 1.25rem; }
.install .panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 1.05rem 1.25rem 1.2rem; }
.install-head { display: flex; gap: 1rem; align-items: flex-start; justify-content: space-between; flex-wrap: wrap; }
.install h2 { margin: 0; font-size: 1.12rem; letter-spacing: -.01em; }
.install p { margin: .35rem 0 0; color: var(--muted); font-size: .9rem; }
.install .docs { font-size: .85rem; flex: none; }
.cmd { display: flex; align-items: stretch; margin-top: .85rem; background: #07090e;
  border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }
.cmd code { flex: 1 1 auto; padding: .7rem .9rem; color: #e6edf3; white-space: nowrap; overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .87rem; }
.cmd .copy { flex: none; border: 0; border-left: 1px solid #30363d; background: transparent;
  color: #19d7c8; font: inherit; font-size: .78rem; font-weight: 650; letter-spacing: .06em;
  padding: 0 .95rem; cursor: pointer; }
.cmd .copy:hover { background: rgba(25, 215, 200, .12); }
.install .alt { font-size: .82rem; }
.install .alt code { color: var(--fg); background: var(--bg); border: 1px solid var(--border);
  border-radius: 6px; padding: .1rem .35rem; font-size: .95em; }
main { max-width: 72rem; margin: 1.5rem auto 3rem; padding: 0 1.25rem; }
.stats { display: grid; gap: .75rem; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr));
  margin: 1.5rem 0; }
.stat { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: .8rem 1rem; }
.stat .n { display: block; font-size: 1.6rem; font-weight: 650; letter-spacing: -.02em; }
.stat .l { color: var(--muted); font-size: .85rem; }
.n.GREEN, td .GREEN { color: var(--green); }
.n.YELLOW { color: var(--yellow); }
.n.RED { color: var(--red); }
.n.pending { color: var(--muted); }
.pipeline { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 1rem 1.25rem; margin: 1.25rem 0 1.5rem; }
.pipeline h2 { margin-top: 0; }
.pipeline-meta { margin: -.25rem 0 .75rem; color: var(--muted); font-size: .85rem; }
.pipeline-stats { margin: .75rem 0 1rem; grid-template-columns: repeat(auto-fit, minmax(8rem, 1fr)); }
.pipeline-grid { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr)); }
.pipeline-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column;
  gap: .35rem; max-height: 15rem; overflow: auto; }
.pipeline-list li { display: flex; justify-content: space-between; gap: .6rem; align-items: baseline;
  padding: .35rem .5rem; background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
  font-size: .84rem; }
.pipeline-list code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: .82em; overflow-wrap: anywhere; }
.pipeline-list .when { color: var(--muted); font-size: .78rem; white-space: nowrap; }
.pipeline-empty { color: var(--muted); font-size: .85rem; margin: .25rem 0; }
.toolbar { display: flex; flex-wrap: wrap; gap: .5rem; align-items: flex-end;
  justify-content: space-between; margin: 1rem 0; }
.search { flex: 1 1 18rem; }
label { display: flex; flex-direction: column; gap: .2rem; color: var(--muted); font-size: .78rem; }
input, select { width: 100%; padding: .55rem .7rem; font: inherit; color: var(--fg);
  background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }
.search input { min-width: 12rem; }
.filters { display: flex; flex-wrap: wrap; gap: .5rem; align-items: flex-end; }
.filters label { min-width: 7rem; }
.filters button, .pager button { font: inherit; font-size: .85rem; padding: .55rem .8rem; cursor: pointer;
  color: var(--fg); background: var(--surface); border: 1px solid var(--border); border-radius: 8px; }
.chips { display: flex; gap: .35rem; flex-wrap: wrap; }
.chips button { font: inherit; font-size: .82rem; padding: .35rem .65rem; cursor: pointer;
  color: var(--fg); background: var(--surface); border: 1px solid var(--border);
  border-radius: 999px; }
.chips button.on { border-color: var(--accent); color: var(--accent); }
table { border-collapse: collapse; width: 100%; font-size: .92rem; }
th, td { padding: .5rem .6rem; border-bottom: 1px solid var(--border); text-align: left;
  vertical-align: top; }
th { color: var(--muted); font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; }
td.num { font-variant-numeric: tabular-nums; }
.pill { display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-size: .78rem;
  font-weight: 650; border: 1px solid currentColor; }
.pill.GREEN { color: var(--green); }
.pill.YELLOW { color: var(--yellow); }
.pill.RED { color: var(--red); }
.pill.pending, .pill.never_resolved, .pill.unavailable, .pill.withdrawn, .pill.stale { color: var(--muted); }
.src { color: var(--muted); font-size: .82rem; }
small { color: var(--muted); }
.muted { color: var(--muted); }
.note { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: .75rem 1rem; color: var(--muted); font-size: .88rem; }
footer { max-width: 72rem; margin: 0 auto 2.5rem; padding: 0 1.25rem; color: var(--muted);
  font-size: .85rem; }
footer .links { display: flex; flex-wrap: wrap; align-items: center; gap: .35rem 1.25rem; margin-top: .6rem; }
footer .links a { display: inline-flex; align-items: center; gap: .4rem; color: var(--muted); }
footer .links a:hover { color: var(--accent); text-decoration: none; }
.pager { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center;
  justify-content: space-between; margin: 1rem 0 2rem; }
.pager button:disabled { opacity: .45; cursor: default; }
.pager .info { color: var(--muted); font-size: .85rem; font-variant-numeric: tabular-nums; }
.empty { display: none; color: var(--muted); padding: 1rem 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .9em; }
@media (max-width: 720px) {
  header { margin-top: 1rem; padding: 0 .9rem; gap: .75rem; }
  .logo { width: 48px; height: 48px; }
  h1 { font-size: 1.3rem; }
  .tag { font-size: .85rem; }
  main { margin-top: 1rem; padding: 0 .9rem; }
  footer { padding: 0 .9rem; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); margin: 1rem 0; }
  .search { flex: 1 1 100%; }
  .filters { width: 100%; }
  .filters label { flex: 1 1 8rem; }
  table, thead, tbody, tr, td { display: block; }
  thead { display: none; }
  tbody tr { background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); margin: .75rem 0; padding: .35rem 0; }
  td { display: flex; justify-content: space-between; gap: 1rem; border: 0;
    padding: .25rem .85rem; overflow-wrap: anywhere; }
  td::before { content: attr(data-label); color: var(--muted); font-size: .72rem;
    text-transform: uppercase; letter-spacing: .04em; flex: none; padding-top: .15rem; }
  td[data-label="repository"] { padding: .4rem .85rem; font-weight: 600; }
  td[data-label="repository"]::before { content: none; }
  .pager button { flex: 1 1 auto; }
  .pager .info { order: -1; width: 100%; text-align: center; }
}
</style></head><body>
<header>
<img class="logo" src="icon.png" alt="RepoBeagle: a neon circuit-board beagle" width="64" height="64">
<div><h1>RepoBeagle</h1><p class="tag">Static safety verdicts for untrusted repositories and model weights</p></div>
<div class="actions">
<a class="install-btn" href="#install"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v11"/><path d="M7.5 9.5 12 14l4.5-4.5"/><path d="M4 20h16"/></svg>Install RepoBeagle</a>
</div>
</header>
<section class="install" id="install" aria-labelledby="install-h">
<div class="panel">
<div class="install-head">
<div>
<h2 id="install-h">Install RepoBeagle</h2>
<p>Linux, macOS or a DGX Spark. The installer pulls the signed hardened image and writes the <code>repobeagle</code> wrapper; a scan never runs repository code.</p>
</div>
<a class="docs" href="https://github.com/javierbits/repobeagle#install">full instructions</a>
</div>
<div class="cmd">
<code id="install-cmd">git clone https://github.com/javierbits/repobeagle &amp;&amp; cd repobeagle &amp;&amp; ./install.sh</code>
<button type="button" class="copy" onclick="navigator.clipboard.writeText(document.getElementById('install-cmd').textContent);this.textContent='COPIED'">COPY</button>
</div>
<p class="alt">No Docker? From the checkout run <code>pipx install .</code> and add <code>--no-docker</code> to every scan.</p>
</div>
</section>
<main>
<section class="stats" aria-label="Catalog statistics">
<div class="stat"><span class="n" id="stat-repos">—</span><span class="l">repositories</span></div>
<div class="stat"><span class="n" id="stat-current">—</span><span class="l">verified current</span></div>
<div class="stat"><span class="n pending" id="stat-pending">—</span><span class="l">pending</span></div>
<div class="stat"><span class="n" id="stat-historical">—</span><span class="l">historical reports</span></div>
<div class="stat"><span class="n GREEN" id="stat-green">—</span><span class="l">GREEN</span></div>
<div class="stat"><span class="n YELLOW" id="stat-yellow">—</span><span class="l">YELLOW</span></div>
<div class="stat"><span class="n RED" id="stat-red">—</span><span class="l">RED</span></div>
</section>
<p class="note" id="catalog-summary" role="status">Loading catalog summary…</p>
<section class="pipeline" id="pipeline" aria-labelledby="pipeline-h">
<h2 id="pipeline-h">Live scanning pipeline</h2>
<p class="pipeline-meta" id="pipeline-meta">Loading pipeline status…</p>
<div class="stats pipeline-stats">
<div class="stat"><span class="n" id="pipeline-inprogress">—</span><span class="l">scanning now</span></div>
<div class="stat"><span class="n" id="pipeline-queued">—</span><span class="l">queued</span></div>
<div class="stat"><span class="n" id="pipeline-candidates">—</span><span class="l">catalog candidates</span></div>
<div class="stat"><span class="n" id="pipeline-failed">—</span><span class="l">failed</span></div>
</div>
<div class="pipeline-grid">
<div><h3>Scanning now</h3><ul class="pipeline-list" id="pipeline-active"></ul><p class="pipeline-empty" id="pipeline-active-empty">No active scans at the last refresh.</p></div>
<div><h3>Next in queue</h3><ul class="pipeline-list" id="pipeline-queue"></ul><p class="pipeline-empty" id="pipeline-queue-empty">Queue is empty.</p></div>
<div><h3>Recently completed</h3><ul class="pipeline-list" id="pipeline-recent"></ul><p class="pipeline-empty" id="pipeline-recent-empty">No completed scans yet.</p></div>
</div>
</section>
<div class="toolbar">
<label class="search" for="query">Filter by repository or verdict
<input id="query" placeholder="e.g. llama, RED, gguf, owner/model" autocomplete="off"></label>
<div class="filters">
<label>Provider <select id="provider"><option value="">All</option></select></label>
<label>Risk <select id="risk"><option value="">All</option><option>GREEN</option><option>YELLOW</option><option>RED</option></select></label>
<label>Status <select id="status"><option value="">All</option><option>verified_current</option><option>pending</option><option>stale</option><option>unavailable</option><option>withdrawn</option><option>never_resolved</option><option value="historical">has historical report</option></select></label>
<label>Coverage <select id="coverage"><option value="">All</option><option>complete</option><option>partial</option></select></label>
<label>Sort <select id="sort"><option value="repo">Repository</option><option value="age">Age</option></select></label>
<button type="button" id="reset">Reset</button>
</div>
</div>
<table><thead><tr><th>repository</th><th>source</th><th>verdict</th><th>assessment / legacy report</th><th>coverage</th><th>revision</th></tr></thead>
<tbody id="rows"></tbody></table>
<p class="empty" id="empty">No repositories match this filter.</p>
<nav class="pager" aria-label="Pagination">
<button type="button" id="prev" disabled>← Previous</button>
<span class="info" id="pageinfo" aria-live="polite"></span>
<button type="button" id="next" disabled>Next →</button>
</nav>
</main>
<footer>
Generated by repobeagle-service. Static analysis only; no repository code is executed.
GREEN is evidence, not proof.
<nav class="links" aria-label="Project links">
<a href="https://github.com/javierbits/repobeagle" rel="noopener">GitHub</a>
<a href="https://x.com/javierbits" rel="noopener">@javierbits</a>
<a href="v1/manifest.json">Catalog JSON</a>
<a href="v1/search/index.json">Search index</a>
<a href="v1/index.json">Index JSON</a>
<a href="v1/pipeline.json">Pipeline JSON</a>
<a href="llms.txt">llms.txt (for agents)</a>
<a href="https://ko-fi.com/javierbits" rel="noopener">support me</a>
</nav>
</footer>
<script>
(function () {
  const byId = id => document.getElementById(id);
  const input = byId('query'), provider = byId('provider'), risk = byId('risk'),
    status = byId('status'), coverage = byId('coverage'), sort = byId('sort'),
    list = byId('rows'), catalog = byId('catalog-summary'), msg = catalog,
    prev = byId('prev'), next = byId('next'), info = byId('pageinfo'), empty = byId('empty');
  const PER_PAGE = 40;
  let items = [], filtered = [], start = 0, counts = {}, asOf = '';
  const read = async p => {
    const r = await fetch(p, {cache: 'no-store'});
    if (!r.ok) throw Error(p);
    return r.json();
  };
  const esc = s => String(s == null ? '' : s);
  const providerLabel = p => ({huggingface: 'Hugging Face', github: 'GitHub', modelscope: 'ModelScope'}[p] || p || '—');
  const pillClass = x => {
    const r = x.risk || '';
    if (['GREEN', 'YELLOW', 'RED'].includes(r)) return r;
    return x.status || 'pending';
  };
  const pillText = x => x.risk || x.status || 'pending';
  const coverageText = x => {
    if (x.complete === true) return 'complete';
    if (x.complete === false) return 'partial';
    if (x.historical && typeof x.historical.complete === 'boolean') return 'historical ' + (x.historical.complete ? 'complete' : 'partial');
    return '—';
  };
  const historicalCount = () => items.filter(x => x.historical).length;
  function summaryText(c, asOfValue) {
    const parts = [];
    if (typeof c.repos === 'number') parts.push(c.repos + ' repositories');
    if (typeof c.verified_current === 'number') parts.push(c.verified_current + ' verified current');
    if (typeof c.pending === 'number') parts.push(c.pending + ' pending');
    if (typeof c.stale === 'number' && c.stale) parts.push(c.stale + ' stale');
    if (typeof c.withdrawn === 'number' && c.withdrawn) parts.push(c.withdrawn + ' withdrawn');
    if (typeof c.unavailable === 'number' && c.unavailable) parts.push(c.unavailable + ' unavailable');
    if (typeof c.never_resolved === 'number' && c.never_resolved) parts.push(c.never_resolved + ' never resolved');
    const providers = c.providers || {};
    const source = Object.keys(providers).map(k => providers[k] + ' ' + providerLabel(k)).join(' · ');
    if (source) parts.push(source);
    if (asOfValue) parts.push('as of ' + asOfValue);
    return parts.join(' · ');
  }
  function setText(id, value) { const el = byId(id); if (el) el.textContent = value == null ? '—' : String(value); }
  function renderStats() {
    const risks = counts.risks || {};
    setText('stat-repos', counts.repos);
    setText('stat-current', counts.verified_current);
    setText('stat-pending', counts.pending);
    setText('stat-historical', historicalCount());
    setText('stat-green', risks.GREEN || 0);
    setText('stat-yellow', risks.YELLOW || 0);
    setText('stat-red', risks.RED || 0);
    catalog.textContent = summaryText(counts, asOf) +
      (historicalCount() ? ' · ' + historicalCount() + ' historical reports' : '') +
      ' · Static analysis only; GREEN is evidence, not proof of safety.';
  }
  function renderPipeline(doc) {
    if (!doc) return;
    const c = doc.counts || {};
    setText('pipeline-inprogress', c.in_progress || 0);
    setText('pipeline-queued', c.queued || 0);
    setText('pipeline-candidates', c.catalog_candidates || 0);
    setText('pipeline-failed', c.failed || 0);
    byId('pipeline-meta').textContent = 'Updated ' + (doc.as_of || '—') +
      ' · public discovery and scan queue. Scans are evidence for the exact revision, not proof of safety.';
    const fill = (id, rows, emptyId, formatter) => {
      const el = byId(id), emptyEl = byId(emptyId);
      el.replaceChildren();
      (rows || []).forEach(row => {
        const li = document.createElement('li');
        const left = document.createElement('span');
        left.appendChild(formatter(row));
        const when = document.createElement('span');
        when.className = 'when';
        when.textContent = row.when || '';
        li.append(left, when);
        el.appendChild(li);
      });
      emptyEl.style.display = (rows && rows.length) ? 'none' : 'block';
    };
    fill('pipeline-active', doc.in_progress, 'pipeline-active-empty', row => {
      const code = document.createElement('code');
      code.textContent = row.repo + '@' + String(row.sha || '').slice(0, 12);
      return code;
    });
    fill('pipeline-queue', doc.queued, 'pipeline-queue-empty', row => {
      const code = document.createElement('code');
      code.textContent = row.repo + '@' + String(row.sha || '').slice(0, 12);
      return code;
    });
    fill('pipeline-recent', doc.recent, 'pipeline-recent-empty', row => {
      const code = document.createElement('code');
      code.textContent = row.repo + ' · ' + (row.verdict || '?');
      return code;
    });
  }
  function render() {
    const needle = input.value.trim().toLowerCase();
    filtered = items.filter(x => {
      const h = x.historical || {};
      const hay = [x.repo, x.provider, x.host, x.status, x.risk, x.outcome, x.action, h.risk, h.outcome, h.action].join(' ').toLowerCase();
      if (needle && hay.indexOf(needle) === -1) return false;
      if (provider.value && x.provider !== provider.value) return false;
      if (risk.value && x.risk !== risk.value) return false;
      if (status.value === 'historical') { if (!x.historical) return false; }
      else if (status.value && x.status !== status.value) return false;
      if (coverage.value === 'complete' && x.complete !== true) return false;
      if (coverage.value === 'partial' && x.complete !== false) return false;
      return true;
    });
    if (sort.value === 'age') {
      filtered.sort((a, b) => String(b.observed_at || '').localeCompare(String(a.observed_at || '')) || a.repo.localeCompare(b.repo));
    } else {
      filtered.sort((a, b) => a.repo.localeCompare(b.repo));
    }
    const pages = Math.max(1, Math.ceil(filtered.length / PER_PAGE));
    if (start >= filtered.length) start = Math.max(0, (pages - 1) * PER_PAGE);
    list.replaceChildren();
    filtered.slice(start, start + PER_PAGE).forEach(x => {
      const tr = document.createElement('tr');
      const cells = [
        ['repository', null],
        ['source', providerLabel(x.provider)],
        ['verdict', null],
        ['assessment', x.action && x.outcome ? x.action + ' · ' + x.outcome : (x.historical ? 'historical' : '—')],
        ['coverage', coverageText(x)],
        ['revision', null],
      ];
      cells.forEach(([label, text]) => {
        const td = document.createElement('td');
        td.dataset.label = label;
        if (label === 'repository') {
          const a = document.createElement('a');
          a.href = x.page;
          a.textContent = x.repo;
          td.appendChild(a);
        } else if (label === 'verdict') {
          const pill = document.createElement('span');
          pill.className = 'pill ' + pillClass(x);
          pill.textContent = pillText(x);
          td.appendChild(pill);
        } else if (label === 'assessment') {
          if (x.action && x.outcome) {
            td.textContent = x.action + ' · ' + x.outcome;
          } else if (x.historical) {
            const a = document.createElement('a');
            a.href = '/' + x.historical.path;
            a.textContent = 'historical ' + (x.historical.risk || '?') + ' · ' +
              (x.historical.action || 'advisory') + ' ' + (x.historical.outcome || '');
            td.appendChild(a);
          } else {
            td.textContent = '—';
          }
        } else if (label === 'revision') {
          const code = document.createElement('code');
          code.textContent = x.head ? String(x.head).slice(0, 12) : 'unresolved';
          const small = document.createElement('small');
          small.textContent = x.observed_at || '';
          td.append(code, document.createElement('br'), small);
        } else {
          if (label === 'source') {
            const span = document.createElement('span');
            span.className = 'src';
            span.textContent = text;
            td.appendChild(span);
          } else {
            td.textContent = text;
          }
        }
        tr.appendChild(td);
      });
      list.appendChild(tr);
    });
    empty.style.display = filtered.length ? 'none' : 'block';
    prev.disabled = start <= 0;
    next.disabled = start + PER_PAGE >= filtered.length;
    info.textContent = filtered.length
      ? 'Page ' + (Math.floor(start / PER_PAGE) + 1) + ' of ' + pages + ' · repositories ' + (start + 1) + '–' + Math.min(start + PER_PAGE, filtered.length) + ' of ' + filtered.length
      : 'Page 1 of 1 · repositories 0 of 0';
  }
  function syncUrl() {
    const p = new URLSearchParams();
    for (const [k, el] of [['q', input], ['provider', provider], ['risk', risk], ['status', status], ['coverage', coverage], ['sort', sort]]) {
      if (el.value) p.set(k, el.value);
    }
    history.replaceState(null, '', p.toString() ? '?' + p : './');
  }
  function fromUrl() {
    const p = new URLSearchParams(location.search);
    input.value = p.get('q') || '';
    provider.value = p.get('provider') || '';
    risk.value = p.get('risk') || '';
    status.value = p.get('status') || '';
    coverage.value = p.get('coverage') || '';
    sort.value = p.get('sort') || 'repo';
  }
  function apply(reset) {
    if (reset) start = 0;
    render();
    syncUrl();
  }
  input.addEventListener('input', () => apply(true));
  for (const el of [provider, risk, status, coverage, sort]) el.addEventListener('change', () => apply(true));
  byId('reset').addEventListener('click', () => {
    for (const el of [input, provider, risk, status, coverage]) el.value = '';
    sort.value = 'repo';
    apply(true);
  });
  prev.addEventListener('click', () => { if (start > 0) { start = Math.max(0, start - PER_PAGE); render(); syncUrl(); } });
  next.addEventListener('click', () => { if (start + PER_PAGE < filtered.length) { start += PER_PAGE; render(); syncUrl(); } });
  window.addEventListener('popstate', () => { fromUrl(); apply(false); });
  async function refreshPipeline() {
    try { renderPipeline(await read('v1/pipeline.json')); }
    catch (err) { byId('pipeline-meta').textContent = 'Pipeline status unavailable.'; }
  }
  (async () => {
    try {
      const [indexDoc, searchDoc] = await Promise.all([read('v1/index.json'), read('v1/search/index.json')]);
      items = indexDoc.items || [];
      counts = searchDoc.counts || {};
      asOf = searchDoc.as_of || indexDoc.as_of || '';
      const providers = counts.providers || {};
      for (const p of Object.keys(providers).sort()) {
        const o = document.createElement('option');
        o.value = p;
        o.textContent = providerLabel(p) + ' (' + providers[p] + ')';
        provider.appendChild(o);
      }
      fromUrl();
      renderStats();
      apply(false);
      refreshPipeline();
      setInterval(refreshPipeline, 15000);
    } catch (err) {
      catalog.textContent = 'Catalog unavailable. Retry later or run the CLI locally.';
      msg.textContent = 'Catalog unavailable. Retry later or run the CLI locally.';
    }
  })();
})();
</script>
</body></html>
"""
