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
<title>RepoBeagle — Security scans for untrusted repositories and AI models</title>
<meta name="description" content="Bad code has a scent. RepoBeagle sniffs out suspicious repositories, malicious scripts and dangerous model files before you trust them.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="RepoBeagle">
<meta property="og:url" content="https://repobeagle.com/">
<meta property="og:title" content="RepoBeagle — Security scans for untrusted repositories and AI models">
<meta property="og:description" content="Bad code has a scent. RepoBeagle sniffs out suspicious repositories, malicious scripts and dangerous model files before you trust them. Don't clone what you haven't sniffed.">
<meta property="og:image" content="https://repobeagle.com/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="RepoBeagle — Security scans for untrusted repositories and AI models">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="RepoBeagle — Security scans for untrusted repositories and AI models">
<meta name="twitter:description" content="Bad code has a scent. Don't clone what you haven't sniffed.">
<meta name="twitter:image" content="https://repobeagle.com/og.png">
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
.tag-quote { margin: .35rem 0 0; color: var(--accent); font-size: .9rem; font-weight: 650; }
.intro { margin: 1.25rem 0 0; color: var(--muted); font-size: .95rem; max-width: none; }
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
.cmd[hidden] { display: none; }
.install-tabs { display: flex; gap: 1.1rem; margin-top: .9rem;
  border-bottom: 1px solid var(--border); }
.install-tabs .tab { border: 0; background: transparent; color: var(--muted);
  font: inherit; font-size: .72rem; font-weight: 700; letter-spacing: .1em;
  padding: .4rem .05rem .45rem; cursor: pointer; border-bottom: 2px solid transparent;
  margin-bottom: -1px; }
.install-tabs .tab:hover { color: var(--fg); }
.install-tabs .tab[aria-selected="true"] { color: var(--accent); border-bottom-color: var(--accent); }
.install-tabs + .cmd { margin-top: .65rem; }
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
.pipeline { position: relative; overflow: hidden; margin: 1.5rem 0; padding: 1.1rem 1.25rem 1.25rem;
  border-radius: 14px; border: 1px solid rgba(34,230,216,.28); background: #05090d; color: #eaf7f7;
  isolation: isolate;
  box-shadow: 0 0 0 1px rgba(255,79,216,.08), 0 18px 50px rgba(0,0,0,.35); }
.pipeline::before { content: ""; position: absolute; inset: 0; pointer-events: none;
  background-image: linear-gradient(rgba(34,230,216,.055) 1px, transparent 1px),
    linear-gradient(90deg, rgba(34,230,216,.055) 1px, transparent 1px);
  background-size: 32px 32px; mask-image: linear-gradient(to bottom, rgba(0,0,0,.9), transparent 88%);
  animation: grid-pan 14s linear infinite; }
.pipeline::after { content: ""; position: absolute; top: -20%; bottom: -20%; left: 0; width: 26%;
  pointer-events: none; z-index: 0;
  background: linear-gradient(100deg, transparent 0%, rgba(34,230,216,.05) 35%,
    rgba(34,230,216,.16) 49%, rgba(255,79,216,.12) 52%, transparent 100%);
  transform: translateX(-130%) skewX(-18deg); animation: panel-beam 7.5s linear infinite; }
.pipeline > * { position: relative; z-index: 1; }
.pipeline h2 { margin: 0; font-size: 1.08rem; letter-spacing: .09em; text-transform: uppercase; color: #eaf7f7; }
.pipeline-head { display: flex; flex-wrap: wrap; gap: .75rem 1rem; align-items: center;
  justify-content: space-between; padding-bottom: .75rem; border-bottom: 1px solid rgba(34,230,216,.18); }
.pipeline-brand { display: flex; align-items: center; gap: .7rem; min-width: 0; }
.pipeline-brand .mark { display: inline-flex; align-items: flex-end; gap: 3px; flex: none; height: 18px; }
.pipeline-brand .mark i { display: block; width: 6px; height: 18px; background: #22e6d8;
  transform: skewY(-18deg); transform-origin: bottom; opacity: .92;
  animation: mark-bar 1.25s ease-in-out infinite; }
.pipeline-brand .mark i:nth-child(1) { animation-delay: -.35s; }
.pipeline-brand .mark i:nth-child(2) { animation-delay: -.1s; }
.pipeline-brand .mark i:nth-child(3) { opacity: .42; animation-delay: -.65s; }
.pipeline-live { display: flex; align-items: center; gap: .45rem; color: #9fb5c4;
  font: .7rem/1.3 ui-monospace, monospace; text-align: right; }
.live-dot { position: relative; width: 8px; height: 8px; border-radius: 50%; background: #22e6d8; flex: none;
  box-shadow: 0 0 12px #22e6d8; animation: live-pulse 1.8s ease-in-out infinite; }
.live-dot::after { content: ""; position: absolute; inset: -4px; border-radius: 50%;
  border: 1px solid rgba(34,230,216,.75); animation: live-ring 1.8s ease-out infinite; }
.pipeline-live.offline .live-dot { background: var(--red); box-shadow: 0 0 12px var(--red); animation: none; }
.pipeline-live.offline .live-dot::after { display: none; }
.live-metrics { display: grid; gap: .6rem; grid-template-columns: repeat(auto-fit, minmax(8.5rem, 1fr));
  margin: .9rem 0 1rem; }
.live-metric { position: relative; overflow: hidden; border: 1px solid rgba(34,230,216,.16);
  border-radius: var(--radius); background: rgba(8,16,24,.78); padding: .65rem .8rem; }
.live-metric .n { display: block; font: 800 1.45rem/1 ui-monospace, monospace; color: #eaf7f7;
  font-variant-numeric: tabular-nums; }
.live-metric .l { color: #8ea6b5; font: .67rem/1.35 ui-monospace, monospace; letter-spacing: .1em;
  text-transform: uppercase; }
.live-metric.hot { border-color: rgba(34,230,216,.55); animation: metric-hot 2.6s ease-in-out infinite; }
.live-metric.hot::after { content: ""; position: absolute; top: 0; bottom: 0; left: 0; width: 28%;
  pointer-events: none; background: linear-gradient(100deg, transparent, rgba(34,230,216,.18), transparent);
  transform: translateX(-130%) skewX(-18deg); animation: metric-sweep 3.2s linear infinite; }
.live-metric.hot .n { color: #22e6d8; text-shadow: 0 0 14px rgba(34,230,216,.55);
  animation: hot-count 1.8s ease-in-out infinite; }
.live-metric.warn .n { color: var(--red); }
.live-grid { display: grid; gap: 1rem; grid-template-columns: minmax(0, 1.08fr) minmax(0, .92fr); }
.live-panel { min-width: 0; border: 1px solid rgba(34,230,216,.16); border-radius: var(--radius); background: rgba(7,13,20,.84);
  padding: .8rem .9rem; }
.panel-head { display: flex; justify-content: space-between; align-items: baseline; gap: .75rem;
  padding-bottom: .45rem; border-bottom: 1px solid rgba(34,230,216,.14);
  color: #8ea6b5; font: .67rem/1.3 ui-monospace, monospace; letter-spacing: .12em;
  text-transform: uppercase; }
.panel-title { color: #22e6d8; font-weight: 700; }
.rail-stage { position: relative; overflow: hidden; margin: .65rem 0 .85rem; padding: .2rem 0; }
.rail-stage::before { content: ""; position: absolute; left: 0; right: 0; top: 50%; height: 1px;
  background: repeating-linear-gradient(90deg, rgba(34,230,216,.32) 0 12px, transparent 12px 24px); }
.rail-sweep { position: absolute; top: 0; bottom: 0; width: 110px; left: -140px; pointer-events: none;
  background: linear-gradient(90deg, transparent, rgba(34,230,216,.19), transparent);
  animation: rail-sweep 2.8s linear infinite; }
.pipeline-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column;
  gap: .35rem; max-height: 13rem; overflow: auto; scrollbar-width: thin; }
.pipeline-list li { display: flex; justify-content: space-between; align-items: center; gap: .6rem;
  padding: .4rem .55rem; background: rgba(5,9,13,.9); border: 1px solid rgba(34,230,216,.14);
  border-left: 2px solid rgba(34,230,216,.45); border-radius: var(--radius); font-size: .82rem; }
#pipeline-active li.active { position: relative; overflow: hidden; border-color: rgba(34,230,216,.42);
  border-left-color: #22e6d8; box-shadow: 0 0 18px rgba(34,230,216,.08); }
#pipeline-active li.active::after { content: ""; position: absolute; top: 0; bottom: 0; left: 0; width: 36%;
  pointer-events: none;
  background: linear-gradient(90deg, transparent, #22e6d8 40%, #eaf7f7 55%, transparent) bottom / 100% 3px no-repeat,
    linear-gradient(90deg, transparent, rgba(34,230,216,.28), transparent);
  transform: translateX(-130%) skewX(-18deg);
  animation: row-scan 1.8s linear infinite; animation-delay: calc(var(--i, 0) * -.6s); }
#pipeline-active li.active code::before { content: "● "; color: #22e6d8;
  text-shadow: 0 0 8px rgba(34,230,216,.85); animation: active-dot 1.1s ease-in-out infinite; }
#pipeline-queue li::before { content: "›"; color: #22e6d8; opacity: .55; flex: none;
  animation: queue-chevron 1.7s ease-in-out infinite;
  animation-delay: calc(var(--i, 0) * -.45s); }
.pipeline-list code { color: #eaf7f7; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: .78em; overflow-wrap: anywhere; }
.pipeline-list .when { color: #7e96a6; font: .68rem ui-monospace, monospace; white-space: nowrap; }
.pipeline-list .meta { color: var(--red); font: .66rem ui-monospace, monospace; white-space: nowrap; }
.pipeline-empty { color: #7e96a6; font-size: .8rem; margin: .3rem 0; }
.lanes { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: .5rem; margin: .65rem 0 .75rem; }
.lane { min-width: 0; padding: .5rem .55rem; border: 1px solid rgba(34,230,216,.16); border-radius: var(--radius);
  background: rgba(5,9,13,.72); }
.lane.ALLOW { border-color: rgba(234,247,247,.24); }
.lane.REVIEW { border-color: rgba(34,230,216,.35); }
.lane.BLOCK { border-color: rgba(255,59,79,.5); }
.lane-head { display: flex; justify-content: space-between; align-items: baseline; gap: .4rem;
  color: #9fb5c4; font: .66rem ui-monospace, monospace; letter-spacing: .1em; }
.lane-head b { color: #eaf7f7; font-size: 1.3rem; font-variant-numeric: tabular-nums; }
.lane.REVIEW .lane-head b { color: #22e6d8; }
.lane.BLOCK .lane-head b { color: var(--red); }
.lane-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 2px; margin-top: .35rem; }
.lane-cell { height: 8px; background: rgba(255,255,255,.05); border: 1px solid rgba(255,255,255,.06);
  border-radius: 3px; }
.lane-cell.on.ALLOW { background: #eaf7f7; box-shadow: 0 0 7px rgba(234,247,247,.55); }
.lane-cell.on.REVIEW { background: #22e6d8; box-shadow: 0 0 7px rgba(34,230,216,.6); }
.lane-cell.on.BLOCK { background: var(--red); box-shadow: 0 0 7px rgba(255,59,79,.65); }
.lane-cell.on { animation: cell-pulse 2.4s ease-in-out infinite;
  animation-delay: calc(var(--i, 0) * 70ms); }
.spark-wrap { border-top: 1px solid rgba(34,230,216,.12); margin-top: .25rem; padding-top: .55rem; }
#pipeline-spark { display: block; width: 100%; height: 44px;
  filter: drop-shadow(0 0 6px rgba(34,230,216,.24)); }
.live-recent .pill { font-size: .66rem; padding: .06rem .35rem; }
@keyframes grid-pan { to { background-position: 32px 32px; } }
@keyframes panel-beam { 0% { transform: translateX(-130%) skewX(-18deg); opacity: 0; }
  10% { opacity: 1; } 78% { opacity: .85; } 100% { transform: translateX(470%) skewX(-18deg); opacity: 0; } }
@keyframes mark-bar { 0%, 100% { transform: skewY(-18deg) scaleY(.48); }
  50% { transform: skewY(-18deg) scaleY(1); } }
@keyframes live-pulse { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: .45; transform: scale(.82); } }
@keyframes live-ring { 0% { transform: scale(.55); opacity: .95; }
  100% { transform: scale(2.2); opacity: 0; } }
@keyframes metric-hot { 0%, 100% { box-shadow: inset 0 0 14px rgba(34,230,216,.07), 0 0 0 rgba(34,230,216,0); }
  50% { box-shadow: inset 0 0 22px rgba(34,230,216,.17), 0 0 24px rgba(34,230,216,.14); } }
@keyframes metric-sweep { 0% { transform: translateX(-130%) skewX(-18deg); }
  100% { transform: translateX(430%) skewX(-18deg); } }
@keyframes hot-count { 0%, 100% { opacity: 1; } 50% { opacity: .62; } }
@keyframes rail-sweep { to { left: 110%; } }
@keyframes row-scan { 0% { transform: translateX(-100%) skewX(-18deg); }
  100% { transform: translateX(280%) skewX(-18deg); } }
@keyframes active-dot { 0%, 100% { opacity: 1; } 50% { opacity: .3; } }
@keyframes queue-chevron { 0%, 100% { transform: translateX(0); opacity: .35; }
  50% { transform: translateX(3px); opacity: 1; } }
@keyframes cell-pulse { 0%, 100% { opacity: 1; filter: brightness(1); }
  50% { opacity: .58; filter: brightness(1.55); } }
@media (max-width: 820px) { .live-grid { grid-template-columns: 1fr; } }
@media (prefers-reduced-motion: reduce) {
  .pipeline::before, .pipeline-brand .mark i, #pipeline-queue li::before, .lane-cell.on {
    animation: none;
  }
  .pipeline::after, .live-dot::after, .live-metric.hot::after, .rail-sweep {
    display: none; animation: none;
  }
  .live-dot, #pipeline-active li.active code::before { animation: active-dot 2.6s ease-in-out infinite; }
  #pipeline-active li.active::after {
    transform: none; width: 100%; top: auto; height: 3px; background: #22e6d8;
    animation: active-dot 2s ease-in-out infinite;
  }
}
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
/* Match the live pipeline's cypherpunk command-gate styling across the page. */
:root { color-scheme: dark; --fg: #eaf7f7; --muted: #8ea6b5; --bg: #04080d;
  --surface: rgba(8, 16, 24, .82); --border: rgba(34, 230, 216, .18);
  --accent: #22e6d8; --green: #3ef2a4; --yellow: #f7c95c; --red: #ff3b4f;
  --radius: 14px; }
body { margin: 0; color: var(--fg); background-color: var(--bg);
  background-image:
    linear-gradient(rgba(34, 230, 216, .045) 1px, transparent 1px),
    linear-gradient(90deg, rgba(34, 230, 216, .045) 1px, transparent 1px),
    radial-gradient(60rem 30rem at 85% -10%, rgba(255, 79, 216, .10), transparent 60%),
    radial-gradient(55rem 28rem at 10% 0, rgba(34, 230, 216, .10), transparent 60%);
  background-size: 32px 32px, 32px 32px, auto, auto; background-attachment: fixed;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
a { color: var(--accent); }
header { max-width: calc(72rem - 2.5rem); width: calc(100% - 2.5rem); margin: 1.5rem auto 0; padding: 1rem 1.25rem;
  border: 1px solid rgba(34, 230, 216, .28); border-radius: var(--radius);
  background: rgba(5, 9, 13, .82);
  box-shadow: 0 0 0 1px rgba(255, 79, 216, .06), 0 18px 50px rgba(0, 0, 0, .35); }
.logo { width: 56px; height: 56px; border: 1px solid rgba(34, 230, 216, .35);
  border-radius: 10px; }
h1 { font-size: 1.3rem; letter-spacing: .09em; text-transform: uppercase; }
h2 { font-size: 1rem; letter-spacing: .08em; text-transform: uppercase; }
.tag { color: var(--muted); font-size: .78rem; letter-spacing: .04em; }
.install { max-width: 72rem; margin: 1rem auto 0; padding: 0 1.25rem; }
.install .panel { background: rgba(5, 9, 13, .82);
  border: 1px solid rgba(34, 230, 216, .28); border-radius: var(--radius);
  box-shadow: 0 0 0 1px rgba(255, 79, 216, .06), 0 18px 50px rgba(0, 0, 0, .35); }
.install-btn { border-radius: var(--radius); }
.logo { border-radius: var(--radius); }
header .actions { gap: .55rem; flex-wrap: wrap; }
.donate-btn { display: inline-flex; align-items: center; gap: .45rem; padding: .55rem .95rem;
  border-radius: var(--radius); font-weight: 650; font-size: .88rem; color: #ff8ae6;
  text-decoration: none; background: rgba(255, 79, 216, .1);
  border: 1px solid rgba(255, 79, 216, .55); box-shadow: 0 0 16px rgba(255, 79, 216, .12); }
.donate-btn:hover { text-decoration: none; color: #04080d; background: #ff4fd8;
  border-color: #ff4fd8; box-shadow: 0 0 22px rgba(255, 79, 216, .4); }
.donate-btn svg { width: 16px; height: 16px; flex: none; }
.support { max-width: 72rem; margin: 1rem auto 0; padding: 0 1.25rem; }
.support .panel { display: flex; align-items: center; justify-content: space-between; gap: 1rem 1.5rem;
  flex-wrap: wrap; padding: 1rem 1.25rem; border-radius: var(--radius);
  border: 1px solid rgba(255, 79, 216, .3);
  background: linear-gradient(100deg, rgba(255, 79, 216, .09), rgba(5, 9, 13, .82) 58%);
  box-shadow: 0 0 0 1px rgba(34, 230, 216, .05), 0 18px 50px rgba(0, 0, 0, .3); }
.support-copy { flex: 1 1 34rem; min-width: 0; }
.support h2 { margin: 0; font-size: .95rem; color: #ffb3f0; }
.support p { margin: .35rem 0 0; color: var(--muted); font-size: .82rem; }
.support-btn { flex: none; display: inline-flex; align-items: center; gap: .45rem; padding: .6rem 1.05rem;
  border-radius: var(--radius); font-weight: 700; font-size: .82rem; color: #061018; text-decoration: none;
  background: linear-gradient(135deg, #ff4fd8, #ff9be9); border: 1px solid rgba(255, 79, 216, .8);
  box-shadow: 0 0 18px rgba(255, 79, 216, .28); }
.support-btn:hover { text-decoration: none; filter: brightness(1.06); }
.support-btn svg { width: 16px; height: 16px; flex: none; }
.install h2 { color: #eaf7f7; }
.install p { color: var(--muted); font-size: .82rem; }
.cmd { background: #04080d; border: 1px solid rgba(34, 230, 216, .24);
  border-radius: var(--radius); }
.cmd code { color: #eaf7f7; font-family: inherit; }
.cmd .copy { border-left: 1px solid rgba(34, 230, 216, .24); color: #22e6d8; }
.install .alt code { background: #04080d; border-color: rgba(34, 230, 216, .24);
  color: #eaf7f7; }
main { max-width: 72rem; margin: 1.25rem auto 3rem; padding: 0 1.25rem; }
.stats { gap: .6rem; margin: 1.25rem 0; }
.stat { background: rgba(8, 16, 24, .78);
  border: 1px solid rgba(34, 230, 216, .18); border-radius: var(--radius); padding: .75rem .85rem; }
.stat .n { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-weight: 800; font-size: 1.55rem; }
.stat .l { color: #8ea6b5; font-size: .67rem; letter-spacing: .1em;
  text-transform: uppercase; }
.note { background: rgba(7, 13, 20, .84);
  border: 1px solid rgba(34, 230, 216, .16); border-radius: var(--radius);
  color: var(--muted); font-size: .78rem; }
.toolbar { gap: .6rem; margin: 1rem 0; padding: .9rem;
  border: 1px solid rgba(34, 230, 216, .16); border-radius: var(--radius);
  background: rgba(7, 13, 20, .84); }
label { color: #8ea6b5; font-size: .67rem; letter-spacing: .1em;
  text-transform: uppercase; }
input, select { color: #eaf7f7; background: #04080d;
  border: 1px solid rgba(34, 230, 216, .24); border-radius: var(--radius);
  font-family: inherit; font-size: .82rem; }
input:focus, select:focus { outline: none; border-color: #22e6d8;
  box-shadow: 0 0 0 2px rgba(34, 230, 216, .15); }
.filters button, .pager button { color: #eaf7f7; background: #07111a;
  border: 1px solid rgba(34, 230, 216, .28); border-radius: var(--radius); font-size: .78rem; }
.filters button:hover, .pager button:hover { border-color: #22e6d8; color: #22e6d8; }
.chips button { color: #eaf7f7; background: #07111a;
  border: 1px solid rgba(34, 230, 216, .24); border-radius: var(--radius); }
.chips button.on { border-color: #ff4fd8; color: #ff4fd8; }
table { font-size: .82rem; }
th { color: #8ea6b5; font-size: .67rem; letter-spacing: .1em; }
th, td { border-bottom: 1px solid rgba(34, 230, 216, .14); }
tbody tr { background: rgba(7, 13, 20, .7); }
tbody tr:hover { background: rgba(34, 230, 216, .06); }
td a { color: #22e6d8; }
.pill { border-radius: var(--radius); font-family: inherit; font-size: .7rem; }
.pill.GREEN { color: #3ef2a4; }
.pill.YELLOW { color: #f7c95c; }
.pill.RED { color: var(--red); }
.src, small, .muted { color: #8ea6b5; }
footer { color: #8ea6b5; font-size: .78rem; }
footer .links a { color: #8ea6b5; }
footer .links a:hover { color: #22e6d8; }
.pager { margin: 1rem 0 2rem; }
.empty { color: #8ea6b5; }
@media (max-width: 720px) {
  header { width: auto; margin: 1rem .6rem 0; padding: .85rem; flex-wrap: wrap;
    align-items: flex-start; gap: .75rem; }
  header > div:not(.actions) { min-width: 0; flex: 1 1 12rem; }
  header .actions { margin-left: 0; width: 100%; gap: .5rem; }
  .install-btn { width: 100%; justify-content: center; }
  .donate-btn { width: 100%; justify-content: center; }
  .install { padding: 0 .6rem; }
  .support { padding: 0 .6rem; }
  .support .panel { padding: .85rem .9rem; }
  .support-btn { width: 100%; justify-content: center; }
  .install .panel { padding: .9rem; }
  main { padding: 0 .6rem; }
  footer { padding: 0 .6rem; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .cmd code { white-space: pre-wrap; overflow-wrap: anywhere; }
  tbody tr { background: rgba(7, 13, 20, .82);
    border: 1px solid rgba(34, 230, 216, .18); border-radius: var(--radius); }
  td::before { color: #8ea6b5; font-size: .67rem; letter-spacing: .1em; }
}
</style></head><body>
<header>
<img class="logo" src="icon.png" alt="RepoBeagle: a neon circuit-board beagle" width="64" height="64">
<div><h1>RepoBeagle</h1><p class="tag">Bad code has a scent.</p><p class="tag-quote">Don't clone what you haven't sniffed.</p></div>
<div class="actions">
<a class="install-btn" href="#install"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v11"/><path d="M7.5 9.5 12 14l4.5-4.5"/><path d="M4 20h16"/></svg>Install RepoBeagle</a>
<a class="donate-btn" href="https://ko-fi.com/javierbits" target="_blank" rel="noopener"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20.3s-7.4-4.5-7.4-10A4.2 4.2 0 0 1 12 7.6a4.2 4.2 0 0 1 7.4 2.7c0 5.5-7.4 10-7.4 10z"/></svg>Donate</a>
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
<div class="install-tabs" role="tablist" aria-label="Install RepoBeagle">
<button type="button" class="tab" id="install-tab-agent" role="tab" aria-selected="true" aria-controls="install-agent">AGENT</button>
<button type="button" class="tab" id="install-tab-terminal" role="tab" aria-selected="false" aria-controls="install-terminal" tabindex="-1">TERMINAL</button>
</div>
<div class="cmd" id="install-agent" role="tabpanel" aria-labelledby="install-tab-agent">
<code id="install-agent-cmd">Set up RepoBeagle from https://github.com/javierbits/repobeagle and read its skill.</code>
<button type="button" class="copy" onclick="navigator.clipboard.writeText(document.getElementById('install-agent-cmd').textContent);this.textContent='COPIED'">COPY</button>
</div>
<div class="cmd" id="install-terminal" role="tabpanel" aria-labelledby="install-tab-terminal" hidden>
<code id="install-cmd">curl -fsSL https://github.com/javierbits/repobeagle/raw/HEAD/install.sh | bash</code>
<button type="button" class="copy" onclick="navigator.clipboard.writeText(document.getElementById('install-cmd').textContent);this.textContent='COPIED'">COPY</button>
</div>
<p class="alt">No Docker? The installer falls back to host tools automatically; light mode is <code>pipx install git+https://github.com/javierbits/repobeagle</code> with <code>--no-docker</code> on every scan.</p>
</div>
</section>
<script>
(function () {
  const tabs = Array.from(document.querySelectorAll('.install-tabs [role="tab"]'));
  const select = id => {
    for (const tab of tabs) {
      const on = tab.id === id;
      tab.setAttribute('aria-selected', on ? 'true' : 'false');
      tab.tabIndex = on ? 0 : -1;
      document.getElementById(tab.getAttribute('aria-controls')).hidden = !on;
    }
  };
  for (const tab of tabs) {
    tab.addEventListener('click', () => select(tab.id));
    tab.addEventListener('keydown', e => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      const step = e.key === 'ArrowRight' ? 1 : -1;
      const next = tabs[(tabs.indexOf(tab) + step + tabs.length) % tabs.length];
      next.focus();
      select(next.id);
    });
  }
})();
</script>
<section class="support" id="support" aria-labelledby="support-h">
<div class="panel">
<div class="support-copy">
<h2 id="support-h">RepoBeagle runs on donations</h2>
<p>No ads, no tracking, no data sales: the scanner, the live catalog and the scanning pipeline stay free and independent thanks to the community that uses them. If RepoBeagle helped you dodge a shady repository or model file, any contribution helps a lot and keeps the service running and improving for everyone.</p>
</div>
<a class="support-btn" href="https://ko-fi.com/javierbits" target="_blank" rel="noopener"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.2 9.4h11.6a1.4 1.4 0 0 1 1.4 1.4v5.1a2.9 2.9 0 0 1-2.9 2.9H7.7a1.5 1.5 0 0 1-1.5-1.5V9.4z"/><path d="M5.4 21.2h13.2"/><path d="M9.6 6.4c.4-1.4-.1-2.6-1.2-3.3"/><path d="M12.6 5.7c.8-2 .3-3.6-1.2-4.6"/></svg>Support on Ko-fi</a>
</div>
</section>
<main>
<p class="intro">RepoBeagle sniffs out suspicious repositories, malicious scripts and dangerous model files before you trust them.</p>
<section class="stats" aria-label="Catalog statistics">
<div class="stat"><span class="n" id="stat-repos">—</span><span class="l">tracked repositories</span></div>
<div class="stat"><span class="n" id="stat-scanned">—</span><span class="l">with a public report</span></div>
<div class="stat"><span class="n GREEN" id="stat-green">—</span><span class="l">green reports</span></div>
<div class="stat"><span class="n YELLOW" id="stat-yellow">—</span><span class="l">yellow reports</span></div>
<div class="stat"><span class="n RED" id="stat-red">—</span><span class="l">red reports</span></div>
<div class="stat"><span class="n" id="stat-current">—</span><span class="l">verified for current revision</span></div>
<div class="stat"><span class="n pending" id="stat-pending">—</span><span class="l">no current verification</span></div>
</section>
<p class="note" id="catalog-summary" role="status">Loading catalog summary…</p>
<section class="pipeline" id="pipeline" aria-labelledby="pipeline-h">
<div class="pipeline-head">
<div class="pipeline-brand"><span class="mark" aria-hidden="true"><i></i><i></i><i></i></span><h2 id="pipeline-h">Live scanning pipeline</h2></div>
<div class="pipeline-live" id="pipeline-live"><span class="live-dot"></span><span id="pipeline-meta">Waiting for live data…</span></div>
</div>
<div class="live-metrics">
<div class="live-metric hot"><span class="n" id="pipeline-inprogress">—</span><span class="l">scanning now</span></div>
<div class="live-metric"><span class="n" id="pipeline-queued">—</span><span class="l">queued</span></div>
<div class="live-metric"><span class="n" id="pipeline-candidates">—</span><span class="l">catalog candidates</span></div>
<div class="live-metric"><span class="n" id="pipeline-scans">—</span><span class="l">scans completed</span></div>
<div class="live-metric warn"><span class="n" id="pipeline-failed">—</span><span class="l">failed jobs</span></div>
</div>
<div class="live-grid">
<div class="live-panel">
<div class="panel-head"><span class="panel-title">Scanning now</span><span id="pipeline-active-count">—</span></div>
<div class="rail-stage"><div class="rail-sweep"></div><ul class="pipeline-list" id="pipeline-active"></ul><p class="pipeline-empty" id="pipeline-active-empty">No active scans at the last refresh.</p></div>
<div class="panel-head"><span>Next in queue</span><span id="pipeline-queue-count">—</span></div>
<ul class="pipeline-list" id="pipeline-queue"></ul><p class="pipeline-empty" id="pipeline-queue-empty">Queue is empty.</p>
</div>
<div class="live-panel">
<div class="panel-head"><span class="panel-title">Recent decisions</span><span>Last 50</span></div>
<div class="lanes">
<div class="lane ALLOW"><div class="lane-head"><span>ALLOW</span><b id="lane-allow">0</b></div><div class="lane-grid" id="lane-allow-grid"></div></div>
<div class="lane REVIEW"><div class="lane-head"><span>REVIEW</span><b id="lane-review">0</b></div><div class="lane-grid" id="lane-review-grid"></div></div>
<div class="lane BLOCK"><div class="lane-head"><span>BLOCK</span><b id="lane-block">0</b></div><div class="lane-grid" id="lane-block-grid"></div></div>
</div>
<div class="spark-wrap"><canvas id="pipeline-spark" height="44" aria-label="Recent scan activity"></canvas></div>
<div class="panel-head"><span>Recent completions</span><span>Newest first</span></div>
<ul class="pipeline-list live-recent" id="pipeline-recent"></ul><p class="pipeline-empty" id="pipeline-recent-empty">No completed scans yet.</p>
</div>
</div>
</section>
<div class="toolbar">
<label class="search" for="query">Filter by repository or verdict
<input id="query" placeholder="e.g. llama, RED, gguf, owner/model" autocomplete="off"></label>
<div class="filters">
<label>Provider <select id="provider"><option value="">All</option></select></label>
<label>Verdict (latest report) <select id="risk"><option value="">All</option><option>GREEN</option><option>YELLOW</option><option>RED</option></select></label>
<label>Status <select id="status"><option value="">All</option><option value="verified_current">verified for current revision</option><option value="pending">no current verification</option><option value="stale">stale</option><option value="unavailable">unavailable</option><option value="withdrawn">withdrawn</option><option value="never_resolved">never resolved</option><option value="historical">has historical report</option></select></label>
<label>Coverage (current or historical) <select id="coverage"><option value="">All</option><option>complete</option><option>partial</option></select></label>
<label>Sort <select id="sort"><option value="repo">Repository</option><option value="age">Age</option></select></label>
<button type="button" id="reset">Reset</button>
</div>
</div>
<table><thead><tr><th>repository</th><th>source</th><th>verdict</th><th>assessment / historical report</th><th>coverage</th><th>revision</th></tr></thead>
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
<a href="https://ko-fi.com/javierbits" target="_blank" rel="noopener">Donate on Ko-fi</a>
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
  let items = [], filtered = [], start = 0, counts = {}, asOf = '', pipelineDoc = null;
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
  const lastVerdict = x => x.risk || (x.historical && x.historical.risk) || null;
  const coverageText = x => {
    if (x.complete === true) return 'complete';
    if (x.complete === false) return 'partial';
    if (x.historical && typeof x.historical.complete === 'boolean') return 'historical ' + (x.historical.complete ? 'complete' : 'partial');
    return '—';
  };
  const knownRisks = () => {
    const risks = {GREEN: 0, YELLOW: 0, RED: 0, unknown: 0};
    items.forEach(x => {
      const value = lastVerdict(x);
      if (Object.prototype.hasOwnProperty.call(risks, value)) risks[value] += 1;
      else if (value) risks.unknown += 1;
    });
    return risks;
  };
  function indexCounts(list) {
    const c = {
      repos: list.length, verified_current: 0, pending: 0, stale: 0, withdrawn: 0,
      unavailable: 0, never_resolved: 0, scanned: 0, providers: {}
    };
    list.forEach(x => {
      const s = x.status || 'pending';
      if (s === 'verified_current') c.verified_current += 1;
      else if (s === 'withdrawn') c.withdrawn += 1;
      else if (s === 'unavailable') c.unavailable += 1;
      else if (s === 'never_resolved') c.never_resolved += 1;
      else if (s === 'stale') { c.stale += 1; c.pending += 1; }
      else c.pending += 1;
      if (lastVerdict(x)) c.scanned += 1;
      const p = x.provider || 'unknown';
      c.providers[p] = (c.providers[p] || 0) + 1;
    });
    return c;
  }
  function summaryText(c, risks, asOfValue) {
    const parts = [];
    if (typeof c.repos === 'number') parts.push(c.repos + ' tracked repositories');
    if (typeof c.scanned === 'number') parts.push(c.scanned + ' with a public report');
    parts.push('reports by latest verdict (one per repository with a report): GREEN ' +
      (risks.GREEN || 0) + ' · YELLOW ' + (risks.YELLOW || 0) + ' · RED ' + (risks.RED || 0) +
      (risks.unknown ? ' · unknown ' + risks.unknown : ''));
    if (typeof c.verified_current === 'number') parts.push(c.verified_current + ' verified for the current revision');
    if (typeof c.pending === 'number') parts.push(c.pending + ' without a current verification');
    if (typeof c.stale === 'number' && c.stale) parts.push(c.stale + ' stale');
    if (typeof c.withdrawn === 'number' && c.withdrawn) parts.push(c.withdrawn + ' withdrawn');
    if (typeof c.unavailable === 'number' && c.unavailable) parts.push(c.unavailable + ' unavailable');
    if (typeof c.never_resolved === 'number' && c.never_resolved) parts.push(c.never_resolved + ' never resolved');
    const providers = c.providers || {};
    const source = Object.keys(providers).sort().map(k => providers[k] + ' ' + providerLabel(k)).join(' · ');
    if (source) parts.push(source);
    if (asOfValue) parts.push('index as of ' + asOfValue);
    return parts.join(' · ');
  }
  function setText(id, value) { const el = byId(id); if (el) el.textContent = value == null ? '—' : String(value); }
  function renderStats() {
    const risks = knownRisks();
    setText('stat-repos', counts.repos);
    setText('stat-scanned', counts.scanned);
    setText('stat-current', counts.verified_current);
    setText('stat-pending', counts.pending);
    setText('stat-green', risks.GREEN || 0);
    setText('stat-yellow', risks.YELLOW || 0);
    setText('stat-red', risks.RED || 0);
    catalog.textContent = summaryText(counts, risks, asOf) +
      ' · Verified means a report matches the current revision; a verdict is the most recent report for that repository (current if verified, otherwise historical) and is not proof of safety.';
  }
  let pipelineTimer = null;
  function outcomeFor(row) {
    if (['ALLOW', 'REVIEW', 'BLOCK'].includes(row.outcome)) return row.outcome;
    if (row.verdict === 'GREEN') return 'ALLOW';
    if (row.verdict === 'RED') return 'BLOCK';
    return 'REVIEW';
  }
  let sparkRows = null, sparkRaf = null, lastSparkFrame = 0;
  const motionQuery = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  function prefersReducedMotion() { return !!(motionQuery && motionQuery.matches); }
  function drawSpark(now) {
    const canvas = byId('pipeline-spark');
    if (!canvas || !canvas.getContext) return;
    const width = Math.max(240, Math.round(canvas.clientWidth || 300));
    const height = 44;
    const dpr = window.devicePixelRatio || 1;
    const pixelWidth = Math.round(width * dpr), pixelHeight = Math.round(height * dpr);
    if (canvas.width !== pixelWidth) canvas.width = pixelWidth;
    if (canvas.height !== pixelHeight) canvas.height = pixelHeight;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = 'rgba(255,255,255,.05)';
    ctx.fillRect(0, height - 1, width, 1);
    const ordered = sparkRows || [];
    const t = prefersReducedMotion() ? 0 : (now || 0);
    const beam = ordered.length ? ((t % 3200) / 3200) * (width + 80) - 40 : -100;
    if (ordered.length) {
      const gap = 2;
      const bar = Math.max(2, (width - gap * (ordered.length - 1)) / ordered.length);
      ordered.forEach((row, index) => {
        const outcome = outcomeFor(row);
        const base = outcome === 'BLOCK' ? 0.95 : outcome === 'REVIEW' ? 0.68 : 0.42;
        const breathe = 0.9 + 0.1 * Math.sin((t / 420) + index * 0.72);
        const barHeight = Math.min(height, height * base * breathe);
        const x = index * (bar + gap);
        const near = Math.max(0, 1 - Math.abs(x + bar / 2 - beam) / 56);
        ctx.globalAlpha = 0.78 + near * 0.22;
        ctx.fillStyle = outcome === 'ALLOW' ? '#eaf7f7' : outcome === 'BLOCK' ? '#ff3b4f' : '#22e6d8';
        ctx.fillRect(x, height - barHeight, Math.max(1, bar - 0.5), barHeight);
        if (near > 0.01) {
          ctx.globalAlpha = near * 0.55;
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(x, height - barHeight, Math.max(1, bar - 0.5), barHeight);
        }
      });
      ctx.globalAlpha = 1;
      const glow = ctx.createLinearGradient(beam - 28, 0, beam + 28, 0);
      glow.addColorStop(0, 'rgba(34,230,216,0)');
      glow.addColorStop(0.5, 'rgba(34,230,216,.5)');
      glow.addColorStop(1, 'rgba(34,230,216,0)');
      ctx.fillStyle = glow;
      ctx.fillRect(beam - 28, 0, 56, height);
      ctx.fillStyle = 'rgba(234,247,247,.55)';
      ctx.fillRect(beam, 0, 1, height);
    }
  }
  function startSpark(rows) {
    sparkRows = (rows || []).slice().reverse();
    drawSpark(performance.now());
    if (prefersReducedMotion()) {
      if (sparkRaf !== null) cancelAnimationFrame(sparkRaf);
      sparkRaf = null;
      return;
    }
    if (!sparkRaf) {
      const tick = now => {
        if (now - lastSparkFrame >= 33) {
          lastSparkFrame = now;
          drawSpark(now);
        }
        sparkRaf = requestAnimationFrame(tick);
      };
      sparkRaf = requestAnimationFrame(tick);
    }
  }
  if (motionQuery && motionQuery.addEventListener) {
    motionQuery.addEventListener('change', () => {
      if (pipelineDoc) startSpark(pipelineDoc.recent);
    });
  }
  function renderLanes(rows) {
    const buckets = {ALLOW: [], REVIEW: [], BLOCK: []};
    (rows || []).forEach(row => buckets[outcomeFor(row)].push(row));
    ['ALLOW', 'REVIEW', 'BLOCK'].forEach(name => {
      const key = name.toLowerCase();
      setText('lane-' + key, buckets[name].length);
      const grid = byId('lane-' + key + '-grid');
      if (!grid) return;
      grid.replaceChildren();
      for (let i = 0; i < 18; i += 1) {
        const cell = document.createElement('span');
        cell.className = 'lane-cell' + (i < Math.min(18, buckets[name].length) ? ' on ' + name : '');
        cell.style.setProperty('--i', i);
        grid.appendChild(cell);
      }
    });
  }
  function renderPipeline(doc, source) {
    if (!doc) return;
    pipelineDoc = doc;
    const c = doc.counts || {};
    setText('pipeline-inprogress', c.in_progress || 0);
    setText('pipeline-queued', c.queued || 0);
    setText('pipeline-candidates', c.catalog_candidates || 0);
    setText('pipeline-scans', c.scans_completed || 0);
    setText('pipeline-failed', c.failed || 0);
    setText('pipeline-active-count', (doc.in_progress || []).length);
    setText('pipeline-queue-count', (doc.queued || []).length);
    byId('pipeline-meta').textContent = doc.as_of || '—';
    const fill = (id, rows, emptyId, formatter, limit, active) => {
      const el = byId(id), emptyEl = byId(emptyId);
      el.replaceChildren();
      const visible = limit ? (rows || []).slice(0, limit) : (rows || []);
      visible.forEach((row, index) => {
        const li = document.createElement('li');
        li.style.setProperty('--i', index);
        if (active) li.classList.add('active');
        const left = document.createElement('span');
        left.appendChild(formatter(row));
        const when = document.createElement('span');
        when.className = 'when';
        when.textContent = row.when || '';
        li.append(left, when);
        el.appendChild(li);
      });
      emptyEl.style.display = visible.length ? 'none' : 'block';
    };
    fill('pipeline-active', doc.in_progress, 'pipeline-active-empty', row => {
      const code = document.createElement('code');
      code.textContent = row.repo + '@' + String(row.sha || '').slice(0, 12);
      return code;
    }, 12, true);
    fill('pipeline-queue', doc.queued, 'pipeline-queue-empty', row => {
      const code = document.createElement('code');
      code.textContent = row.repo + '@' + String(row.sha || '').slice(0, 12);
      return code;
    }, 12);
    fill('pipeline-recent', doc.recent, 'pipeline-recent-empty', row => {
      const wrap = document.createElement('span');
      const pill = document.createElement('span');
      pill.className = 'pill ' + (row.verdict || 'pending');
      pill.textContent = row.verdict || '?';
      const code = document.createElement('code');
      code.textContent = ' ' + row.repo + (row.outcome ? ' · ' + row.outcome : '');
      wrap.append(pill, code);
      return wrap;
    }, 12);
    renderLanes(doc.recent || []);
    startSpark(doc.recent || []);
  }
  function render() {
    const needle = input.value.trim().toLowerCase();
    filtered = items.filter(x => {
      const h = x.historical || {};
      const hay = [x.repo, x.provider, x.host, x.status, x.risk, x.outcome, x.action, h.risk, h.outcome, h.action].join(' ').toLowerCase();
      if (needle && hay.indexOf(needle) === -1) return false;
      if (provider.value && x.provider !== provider.value) return false;
      const knownRisk = lastVerdict(x);
      if (risk.value && knownRisk !== risk.value) return false;
      if (status.value === 'historical') { if (!x.historical) return false; }
      else if (status.value && x.status !== status.value) return false;
      const complete = x.complete != null ? x.complete : (x.historical ? x.historical.complete : null);
      if (coverage.value === 'complete' && complete !== true) return false;
      if (coverage.value === 'partial' && complete !== false) return false;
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
            td.textContent = 'current ' + x.action + ' · ' + x.outcome;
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
      if (!el.value) continue;
      if (k === 'sort' && el.value === 'repo') continue;
      p.set(k, el.value);
    }
    history.replaceState(null, '', p.toString() ? '?' + p : location.pathname);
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
    let doc = null;
    try { doc = await read('v1/pipeline.json'); } catch (err) {}
    if (doc) {
      const stamp = doc.as_of ? Date.parse(doc.as_of) : NaN;
      const age = Number.isFinite(stamp) ? Math.max(0, Math.round((Date.now() - stamp) / 1000)) : null;
      const stale = age === null || age > 30;
      renderPipeline(doc, stale ? 'stale snapshot' : 'same-origin snapshot');
      const liveEl = byId('pipeline-live');
      if (liveEl) liveEl.classList.toggle('offline', stale);
      byId('pipeline-meta').textContent = (doc.as_of || 'unknown') +
        (age === null ? ' · age unknown' : (stale ? ' · stale ' : ' · live ') + age + 's ago');
    } else {
      const liveEl = byId('pipeline-live');
      if (liveEl) liveEl.classList.add('offline');
      byId('pipeline-meta').textContent = 'Pipeline status unavailable; retrying.';
    }
    clearTimeout(pipelineTimer);
    pipelineTimer = setTimeout(refreshPipeline, 2000);
  }
  (async () => {
    try {
      const indexDoc = await read('v1/index.json');
      items = indexDoc.items || [];
      counts = indexCounts(items);
      asOf = indexDoc.as_of || '';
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
      window.addEventListener('resize', () => { if (pipelineDoc) drawSpark(performance.now()); });
      document.addEventListener('visibilitychange', () => {
        if (!document.hidden) { clearTimeout(pipelineTimer); refreshPipeline(); }
      });
    } catch (err) {
      catalog.textContent = 'Catalog unavailable. Retry later or run the CLI locally.';
      msg.textContent = 'Catalog unavailable. Retry later or run the CLI locally.';
    }
  })();
})();
</script>
</body></html>
"""
