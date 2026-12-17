"""Static site for the continuous scan service: latest verdicts plus per-repo history.

Layout:
  index.html                         latest verdict per repo, searchable/filterable
  repo.html                          one page for any repo (`?repo=owner/name`), loads its history JSON
  history/<owner>/<name>.json        every scanned commit for that repo, newest first
  report/<owner>/<name>/<sha>/<ruleset>.html   findings for one scan
  results/<owner>/<name>/<sha>/<ruleset>.json  immutable raw report (written by the worker)
  changes.json                       recent verdict changes (for alerts/agents)
  llms.txt                           machine-readable orientation
"""

from __future__ import annotations

import html
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .db import State

VERDICT_RANK = {"GREEN": 0, "YELLOW": 1, "RED": 2}
VERDICT_COLOR = {"GREEN": "#1a7f37", "YELLOW": "#9a6700", "RED": "#cf222e"}
VERDICT_CLASS = {"GREEN": "GREEN", "YELLOW": "YELLOW", "RED": "RED"}

CSS = """
:root { color-scheme: light dark; --fg:#1f2328; --muted:#59636e; --bg:#fff;
  --surface:#f6f8fa; --border:#d1d9e0; --accent:#0969da; --green:#1a7f37;
  --yellow:#9a6700; --red:#cf222e; --radius:10px; }
@media (prefers-color-scheme: dark) { :root { --fg:#e6edf3; --muted:#9198a1;
  --bg:#0d1117; --surface:#161b22; --border:#30363d; --accent:#4493f8;
  --green:#3fb950; --yellow:#d29922; --red:#f85149; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font-family:ui-sans-serif,system-ui,sans-serif; line-height:1.5; }
a { color:var(--accent); text-decoration:none; } a:hover { text-decoration:underline; }
header { max-width:72rem; margin:2rem auto 0; padding:0 1.25rem; }
h1 { margin:0; font-size:1.55rem; letter-spacing:-.02em; }
h2 { font-size:1.15rem; margin:1.5rem 0 .5rem; }
.tag { margin:.15rem 0 0; color:var(--muted); font-size:.92rem; }
main { max-width:72rem; margin:1.5rem auto 3rem; padding:0 1.25rem; }
.stats { display:grid; gap:.75rem; grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));
  margin:1.5rem 0; }
.stat { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius);
  padding:.8rem 1rem; }
.stat .n { display:block; font-size:1.6rem; font-weight:650; letter-spacing:-.02em; }
.stat .l { color:var(--muted); font-size:.85rem; }
.n.GREEN { color:var(--green); } .n.YELLOW { color:var(--yellow); } .n.RED { color:var(--red); }
.toolbar { display:flex; flex-wrap:wrap; gap:.5rem; align-items:center;
  justify-content:space-between; margin:1rem 0; }
.search { flex:1 1 18rem; }
input { width:100%; padding:.55rem .7rem; font:inherit; color:var(--fg);
  background:var(--surface); border:1px solid var(--border); border-radius:8px; }
.chips { display:flex; gap:.35rem; flex-wrap:wrap; }
.chips button { font:inherit; font-size:.82rem; padding:.35rem .65rem; cursor:pointer;
  color:var(--fg); background:var(--surface); border:1px solid var(--border); border-radius:999px; }
.chips button.on { border-color:var(--accent); color:var(--accent); }
table { border-collapse:collapse; width:100%; font-size:.92rem; }
th,td { padding:.5rem .6rem; border-bottom:1px solid var(--border); text-align:left;
  vertical-align:top; }
th { color:var(--muted); font-size:.78rem; text-transform:uppercase; letter-spacing:.04em; }
td.num { font-variant-numeric:tabular-nums; }
.pill { display:inline-block; padding:.1rem .5rem; border-radius:999px; font-size:.78rem;
  font-weight:650; border:1px solid currentColor; }
.pill.GREEN { color:var(--green); } .pill.YELLOW { color:var(--yellow); }
.pill.RED { color:var(--red); }
small,.muted { color:var(--muted); }
.note { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius);
  padding:.75rem 1rem; color:var(--muted); font-size:.88rem; }
.change { font-size:.82rem; color:var(--muted); }
.change.bad { color:var(--red); font-weight:600; }
.change.good { color:var(--green); font-weight:600; }
.pager { display:flex; flex-wrap:wrap; gap:.5rem; align-items:center;
  justify-content:space-between; margin:1rem 0 2rem; }
.pager button { font:inherit; font-size:.88rem; padding:.45rem .9rem; cursor:pointer;
  color:var(--fg); background:var(--surface); border:1px solid var(--border); border-radius:8px; }
.pager button:disabled { opacity:.45; cursor:default; }
.pager .info { color:var(--muted); font-size:.85rem; font-variant-numeric:tabular-nums; }
.empty { display:none; color:var(--muted); padding:1rem 0; }
footer { max-width:72rem; margin:0 auto 2.5rem; padding:0 1.25rem; color:var(--muted); font-size:.85rem; }
code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:.9em; }
@media (max-width:720px) {
  header { margin-top:1rem; padding:0 .9rem; } main { padding:0 .9rem; }
  .stats { grid-template-columns:repeat(2,minmax(0,1fr)); }
  table,thead,tbody,tr,td { display:block; } thead { display:none; }
  tbody tr { background:var(--surface); border:1px solid var(--border);
    border-radius:var(--radius); margin:.75rem 0; padding:.35rem 0; }
  td { display:flex; justify-content:space-between; gap:1rem; border:0;
    padding:.25rem .85rem; overflow-wrap:anywhere; }
  td::before { content:attr(data-label); color:var(--muted); font-size:.72rem;
    text-transform:uppercase; letter-spacing:.04em; flex:none; padding-top:.15rem; }
}
"""


def _atomic_write(path: Path, data: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    if isinstance(data, str):
        tmp.write_text(data, encoding="utf-8")
    else:
        tmp.write_bytes(data)
    os.replace(tmp, path)


def _load_counts(row: dict[str, Any]) -> dict[str, Any]:
    try:
        counts = json.loads(row.get("counts_json") or "{}")
    except (TypeError, ValueError):
        counts = {}
    return counts if isinstance(counts, dict) else {}


def _scan_record(row: dict[str, Any]) -> dict[str, Any]:
    repo = row["repo"]
    owner, name = repo.split("/", 1)
    sha = row["sha"]
    ruleset_version = row.get("ruleset_version") or "unknown"
    safe_ruleset = "".join(
        c if c.isalnum() or c in "._-" else "_" for c in ruleset_version
    )
    safe_ruleset = row.get("report_digest") or safe_ruleset
    report_path = row.get("report_path") or ""
    report_html = ""
    if report_path:
        report_html = f"report/{owner}/{name}/{sha}/{safe_ruleset}.html"
    return {
        "repo": repo,
        "sha": sha,
        "short_sha": sha[:12],
        "scanned_at": row.get("scanned_at"),
        "verdict": row.get("verdict"),
        "counts": _load_counts(row),
        "ruleset": row.get("ruleset"),
        "ruleset_version": ruleset_version,
        "scanner_version": row.get("scanner_version"),
        "profile": row.get("profile"),
        "complete": bool(row.get("complete")),
        "tools_ok": bool(row.get("tools_ok")),
        "report_path": report_path,
        "report_html": report_html,
        "scanned_sha": row.get("scanned_sha"),
    }


def _verdict_pill(verdict: str) -> str:
    v = verdict if verdict in VERDICT_COLOR else "?"
    return f'<span class="pill {VERDICT_CLASS.get(v, "")}">{html.escape(str(v))}</span>'


def _change_text(previous: str | None, current: str | None) -> tuple[str, str]:
    if not previous or previous == current:
        return "", ""
    if current not in VERDICT_RANK or previous not in VERDICT_RANK:
        return f"{previous} → {current}", ""
    if VERDICT_RANK[current] > VERDICT_RANK[previous]:
        return f"{previous} → {current}", "bad"
    return f"{previous} → {current}", "good"


def _render_report_html(
    report: dict[str, Any], repo: str, sha: str, raw_rel: str
) -> str:
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    verdict = str(report.get("verdict") or "?")
    counts = report.get("counts") or {}
    findings = [
        f
        for f in (report.get("findings") or [])
        if isinstance(f, dict)
        and f.get("severity") in ("critical", "high", "medium", "low", "info")
    ]
    findings.sort(
        key=lambda f: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
                str(f.get("severity")), 5
            ),
            str(f.get("file") or ""),
            int(f.get("line") or 0),
        )
    )
    rows = []
    for f in findings:
        loc = (
            f"{f.get('file')}:{f.get('line')}"
            if f.get("line")
            else str(f.get("file") or "?")
        )
        extra = ""
        if f.get("meaning"):
            extra += f"<div class='muted'>{html.escape(str(f['meaning']))}</div>"
        if f.get("remediation"):
            extra += (
                f"<div class='muted'>fix: {html.escape(str(f['remediation']))}</div>"
            )
        rows.append(
            "<tr>"
            f"<td data-label='severity'>{html.escape(str(f.get('severity') or ''))}</td>"
            f"<td data-label='rule'><code>{html.escape(str(f.get('rule') or f.get('title') or ''))}</code></td>"
            f"<td data-label='location'><code>{html.escape(loc)}</code></td>"
            f"<td data-label='finding'>{html.escape(str(f.get('title') or ''))}{extra}</td>"
            "</tr>"
        )
    facts = [
        f"repo: {repo}",
        f"commit: {sha}",
        f"scanned: {meta.get('scanned_at', '?')}",
        f"ruleset: {meta.get('ruleset', '?')} ({meta.get('ruleset_version', '?')})",
        f"profile: {meta.get('profile', '?')}",
        f"complete: {meta.get('complete', '?')}",
    ]
    count_line = " · ".join(
        f"{s} {counts.get(s, 0)}" for s in ("critical", "high", "medium", "low", "info")
    )
    back = f"../../../../repo.html?repo={html.escape(repo)}"
    table = (
        "<table><thead><tr><th>severity</th><th>rule</th><th>location</th><th>finding</th></tr></thead>"
        "<tbody>" + "".join(rows) + "</tbody></table>"
        if rows
        else "<p>No findings.</p>"
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(repo)}@{sha[:12]} · RepoBeagle</title>"
        f"<style>{CSS}</style></head><body>"
        f"<header><h1>{html.escape(repo)} {_verdict_pill(verdict)}</h1>"
        f"<p class='tag'>{html.escape(' · '.join(facts))}</p></header>"
        f"<main><p class='note'>{html.escape(count_line)}</p>"
        f"<p><a href='{back}'>← scan history</a> · "
        f"<a href='../../../../{html.escape(raw_rel)}'>raw report.json</a></p>"
        f"{table}</main></body></html>"
    )


def _index_html(
    latest: list[dict[str, Any]],
    stats: dict[str, Any],
    generated: str,
    title: str,
    max_rows: int | None = None,
) -> str:
    by_verdict = stats.get("verdicts") or {}
    rows = []
    changes = []
    shown = latest[:max_rows] if max_rows else latest
    for item in shown:
        repo = item["repo"]
        rec = item["scan"]
        prev = item.get("previous_verdict")
        change, change_class = _change_text(prev, rec["verdict"])
        counts = rec["counts"]
        rows.append(
            f'<tr data-v="{html.escape(str(rec["verdict"]))}" '
            f'data-text="{html.escape(repo.lower())} {html.escape(str(rec["verdict"]).lower())}">'
            f'<td data-label="repository"><a href="repo.html?repo={html.escape(repo)}">'
            f"{html.escape(repo)}</a></td>"
            f'<td data-label="verdict">{_verdict_pill(str(rec["verdict"]))}'
            + (
                f'<div class="change {change_class}">{html.escape(change)}</div>'
                if change
                else ""
            )
            + "</td>"
            f'<td class="num" data-label="critical">{counts.get("critical", 0)}</td>'
            f'<td class="num" data-label="high">{counts.get("high", 0)}</td>'
            f'<td class="num" data-label="medium">{counts.get("medium", 0)}</td>'
            f'<td class="num" data-label="low">{counts.get("low", 0)}</td>'
            f'<td data-label="commit"><code>{html.escape(rec["short_sha"])}</code>'
            f"<br><small>{html.escape(str(rec['scanned_at'] or ''))}</small></td>"
            f'<td data-label="scans">{item["scan_count"]}</td></tr>'
        )
        if change and change_class == "bad":
            changes.append((rec["scanned_at"] or "", repo, rec, change))
    changes.sort(key=lambda x: x[0], reverse=True)
    change_rows = "".join(
        f'<li><a href="repo.html?repo={html.escape(repo)}">{html.escape(repo)}</a> '
        f"{_verdict_pill(str(rec['verdict']))} <span class='change bad'>{html.escape(change)}</span> "
        f"<small>{html.escape(ts)} · <code>{html.escape(rec['short_sha'])}</code></small></li>"
        for ts, repo, rec, change in changes[:20]
    )
    recent = (
        f"<h2>Recent verdict regressions</h2><ul>{change_rows}</ul>"
        if change_rows
        else "<p class='note'>No verdict regressions recorded yet.</p>"
    )
    generated_esc = html.escape(generated)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>{CSS}</style></head><body>
<header><h1>{html.escape(title)}</h1>
<p class="tag">Static safety verdicts for Hugging Face repositories, tracked per commit</p></header>
<main>
<section class="stats">
<div class="stat"><span class="n">{stats.get("repos", 0)}</span><span class="l">repositories</span></div>
<div class="stat"><span class="n">{stats.get("scans", 0)}</span><span class="l">scans recorded</span></div>
<div class="stat"><span class="n GREEN">{by_verdict.get("GREEN", 0)}</span><span class="l">GREEN</span></div>
<div class="stat"><span class="n YELLOW">{by_verdict.get("YELLOW", 0)}</span><span class="l">YELLOW</span></div>
<div class="stat"><span class="n RED">{by_verdict.get("RED", 0)}</span><span class="l">RED</span></div>
</section>
<p class="note">Generated {generated_esc}. Static analysis only: code, configs, and weight headers are
inspected; repository code is never executed and tensor-level poisoning cannot be detected.
A GREEN verdict is evidence, not proof. Complete/tool coverage is shown per scan on each repository page.</p>
{recent}
<div class="toolbar">
<label class="search" for="q">Filter by repository or verdict
<input id="q" placeholder="e.g. llama, RED, gguf" autocomplete="off"></label>
<div class="chips" id="v">
<button data-v="" class="on">All</button><button data-v="GREEN">GREEN</button>
<button data-v="YELLOW">YELLOW</button><button data-v="RED">RED</button>
</div>
</div>
<table><thead><tr><th>repository</th><th>verdict</th><th>crit</th><th>high</th>
<th>med</th><th>low</th><th>scanned</th><th>scans</th></tr></thead>
<tbody>
{chr(10).join(rows)}
</tbody></table>
<p class="empty" id="empty">No repositories match this filter.</p>
<nav class="pager" aria-label="Pagination">
<button type="button" id="prev" disabled>← Previous</button>
<span class="info" id="pageinfo" aria-live="polite"></span>
<button type="button" id="next" disabled>Next →</button>
</nav>
</main>
<footer>Generated by repobeagle-service at {generated_esc}.
<a href="changes.json">changes.json</a> · <a href="llms.txt">llms.txt</a></footer>
<script>
(function () {{
  var PER_PAGE = 50, q = document.getElementById('q'), v = '',
      chips = document.getElementById('v'), prev = document.getElementById('prev'),
      next = document.getElementById('next'), info = document.getElementById('pageinfo'),
      empty = document.getElementById('empty'), page = 1, matched = [],
      rows = Array.prototype.slice.call(document.querySelectorAll('tbody tr'));
  function render() {{
    var pages = Math.max(1, Math.ceil(matched.length / PER_PAGE));
    if (page > pages) page = pages;
    var start = (page - 1) * PER_PAGE, end = Math.min(start + PER_PAGE, matched.length);
    rows.forEach(function (tr) {{ tr.style.display = 'none'; }});
    matched.slice(start, end).forEach(function (tr) {{ tr.style.display = ''; }});
    empty.style.display = matched.length ? 'none' : 'block';
    prev.disabled = page <= 1; next.disabled = page >= pages;
    info.textContent = matched.length
      ? 'Page ' + page + ' of ' + pages + ' · repositories ' + (start + 1) +
        '–' + end + ' of ' + matched.length
      : 'Page 1 of 1 · repositories 0 of 0';
  }}
  function apply(reset) {{
    var needle = q.value.toLowerCase();
    matched = rows.filter(function (tr) {{
      return (!v || tr.dataset.v === v) &&
        tr.dataset.text.toLowerCase().indexOf(needle) !== -1;
    }});
    if (reset) page = 1;
    render();
  }}
  q.addEventListener('input', function () {{ apply(true); }});
  chips.addEventListener('click', function (e) {{
    var b = e.target.closest('button'); if (!b) return;
    v = b.dataset.v || '';
    chips.querySelectorAll('button').forEach(function (x) {{ x.classList.toggle('on', x === b); }});
    apply(true);
  }});
  prev.addEventListener('click', function () {{ if (page > 1) {{ page--; render(); }} }});
  next.addEventListener('click', function () {{ page++; render(); }});
  apply(false);
}})();
</script>
</body></html>
"""


REPO_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Repository scan history · RepoBeagle</title>
<style>__CSS__</style></head><body>
<header><h1 id="title">Repository scan history</h1><p class="tag" id="subtitle"></p></header>
<main>
<p><a href="index.html">← all repositories</a></p>
<p class="note" id="note"></p>
<div id="content"></div>
</main>
<footer>Static analysis only. GREEN is evidence, not proof.</footer>
<script>
(function () {
  var params = new URLSearchParams(location.search);
  var repo = params.get('repo') || '';
  var title = document.getElementById('title'), subtitle = document.getElementById('subtitle');
  var note = document.getElementById('note'), content = document.getElementById('content');
  if (!/^[A-Za-z0-9_][A-Za-z0-9_@.-]*\\/[A-Za-z0-9_.-]+$/.test(repo)) {
    title.textContent = 'Repository scan history';
    note.textContent = 'Missing or invalid ?repo=owner/name parameter.';
    return;
  }
  title.textContent = repo;
  fetch('history/' + repo + '.json').then(function (r) {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).then(function (doc) {
    var scans = doc.scans || [];
    var latest = scans[0] || {};
    subtitle.textContent = scans.length + ' scan(s) · latest commit ' +
      (latest.sha || '?').slice(0, 12) + ' · ' + (latest.scanned_at || '?');
    note.innerHTML = 'Verdicts cover code, configuration, tokenizer/chat templates and weight headers. ' +
      'Tensor-level poisoning is not detectable statically.';
    var rows = scans.map(function (s) {
      var counts = s.counts || {};
      var links = [];
      if (s.report_html) links.push('<a href="' + s.report_html + '">findings</a>');
      if (s.report_path) links.push('<a href="' + s.report_path + '">raw JSON</a>');
      var flags = (s.complete ? 'complete' : 'INCOMPLETE') +
        (s.tools_ok ? '' : ' · tool gap');
      return '<tr>' +
        '<td data-label="commit"><code>' + (s.sha || '').slice(0, 12) + '</code></td>' +
        '<td data-label="scanned">' + (s.scanned_at || '') + '</td>' +
        '<td data-label="verdict"><span class="pill ' + (s.verdict || '') + '">' +
          (s.verdict || '?') + '</span></td>' +
        '<td data-label="counts">' + (counts.critical || 0) + ' / ' + (counts.high || 0) +
          ' / ' + (counts.medium || 0) + ' / ' + (counts.low || 0) + '</td>' +
        '<td data-label="ruleset"><code>' + (s.ruleset_version || '?') + '</code></td>' +
        '<td data-label="flags">' + flags + '</td>' +
        '<td data-label="report">' + links.join(' · ') + '</td>' +
        '</tr>';
    }).join('');
    var change = '';
    if (scans.length > 1 && scans[0].verdict !== scans[1].verdict) {
      change = '<p class="note">Verdict changed: ' + scans[1].verdict + ' → ' +
        scans[0].verdict + ' between commits ' + (scans[1].sha || '').slice(0, 12) +
        ' and ' + (scans[0].sha || '').slice(0, 12) + '.</p>';
    }
    content.innerHTML = change +
      '<table><thead><tr><th>commit</th><th>scanned (UTC)</th><th>verdict</th>' +
      '<th>crit / high / med / low</th><th>ruleset</th><th>flags</th><th>report</th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table>';
  }).catch(function (err) {
    note.textContent = 'No history found for ' + repo + ' (' + err.message + ').';
  });
})();
</script>
</body></html>
"""


def build_site(
    state: State,
    out_dir: str | Path,
    *,
    title: str = "RepoBeagle HF Index",
    max_rows: int | None = None,
) -> dict[str, Any]:
    """Write the static site from SQLite state; does not rescan anything."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    histories = state.all_history()

    latest_rows: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    for repo in sorted(histories):
        rows = histories[repo]
        scans = [_scan_record(r) for r in rows]
        owner, name = repo.split("/", 1)
        hist_rel = f"history/{owner}/{name}.json"
        _atomic_write(
            out / hist_rel,
            json.dumps({"repo": repo, "latest": scans[0], "scans": scans}, indent=2),
        )
        for rec in scans:
            if not rec["report_path"]:
                continue
            report_file = out / rec["report_path"]
            if not report_file.is_file():
                continue
            try:
                report = json.loads(report_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            html_rel = rec["report_html"]
            _atomic_write(
                out / html_rel,
                _render_report_html(report, repo, rec["sha"], rec["report_path"]),
            )
        previous_verdict = scans[1]["verdict"] if len(scans) > 1 else None
        latest_rows.append(
            {
                "repo": repo,
                "scan": scans[0],
                "previous_verdict": previous_verdict,
                "scan_count": len(scans),
            }
        )
        if previous_verdict and previous_verdict != scans[0]["verdict"]:
            _, kind = _change_text(previous_verdict, scans[0]["verdict"])
            changes.append(
                {
                    "repo": repo,
                    "from": previous_verdict,
                    "to": scans[0]["verdict"],
                    "regression": kind == "bad",
                    "sha": scans[0]["sha"],
                    "scanned_at": scans[0]["scanned_at"],
                    "report_html": scans[0]["report_html"],
                    "report_path": scans[0]["report_path"],
                }
            )

    stats = state.stats()
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    _atomic_write(
        out / "index.html", _index_html(latest_rows, stats, generated, title, max_rows)
    )
    _atomic_write(out / "repo.html", REPO_HTML.replace("__CSS__", CSS))
    changes.sort(key=lambda c: str(c.get("scanned_at") or ""), reverse=True)
    _atomic_write(out / "changes.json", json.dumps(changes, indent=2))
    _atomic_write(
        out / "llms.txt",
        f"# {title}\n\n"
        f"Generated {generated}.\n"
        f"Repositories: {stats.get('repos', 0)} · scans: {stats.get('scans', 0)} · "
        f"verdicts: {json.dumps(stats.get('verdicts') or {}, sort_keys=True)}\n\n"
        "Each repository has every scanned commit at history/<owner>/<name>.json and a page at\n"
        "repo.html?repo=<owner>/<name>. Raw reports live at results/<owner>/<name>/<sha>/<ruleset>.json.\n"
        "Static analysis only; tensor-level poisoning is not detectable; GREEN is evidence, not proof.\n",
    )
    return {
        "repos": stats.get("repos", 0),
        "scans": stats.get("scans", 0),
        "out": str(out),
    }
