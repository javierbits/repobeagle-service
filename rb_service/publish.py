"""Private staging publisher. No deployment, network credentials or DNS access."""

import argparse
import html
import json
import os
import re
import sqlite3
import subprocess
import tempfile
from pathlib import Path

from .archive import digest, inspect, store
from .sources import identity, legacy, revision
from .worker import OUTCOMES, validate


def encode(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def atomic(path, data):
    if path.exists() and path.read_bytes() == data:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as t:
        t.write(data)
        t.flush()
        os.fsync(t.fileno())
    os.replace(t.name, path)


def checked(path, sha):
    raw = path.read_bytes()
    if digest(raw) != sha:
        raise ValueError("object digest mismatch")
    return raw


def slug(repo):
    return "/".join(identity(repo))


SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
 id INTEGER PRIMARY KEY,repo TEXT,sha TEXT,report TEXT UNIQUE,bundle TEXT,
 path TEXT, scanned TEXT,risk TEXT,action TEXT,outcome TEXT,complete INTEGER,missing TEXT);
CREATE INDEX IF NOT EXISTS by_repo ON evidence(repo,id DESC);
CREATE TABLE IF NOT EXISTS catalog (
 repo TEXT PRIMARY KEY, bucket TEXT, head TEXT, chosen INTEGER, generation INTEGER DEFAULT 0,
 dirty INTEGER DEFAULT 1, alias TEXT UNIQUE, unavailable INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS by_bucket ON catalog(bucket);
CREATE TABLE IF NOT EXISTS chunks(repo TEXT, first_id INTEGER, last_id INTEGER, path TEXT,
 PRIMARY KEY(repo,first_id));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS releases(repo TEXT,attempt INTEGER,PRIMARY KEY(repo,attempt));
"""


class Publisher:
    """One trusted writer. Objects first, durable dirty records next, manifest last."""

    def __init__(self, db, out):
        self.db = sqlite3.connect(db)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)

    def _add(self, repo, sha, raw, sig, path, alias=None):
        revision(sha)
        identity(repo)
        doc = json.loads(raw)
        meta = doc["meta"]
        decision = doc.get("decision") or {}
        rh, bh = digest(raw), digest(sig)
        store(self.out / path, raw)
        store(self.out / (path[:-5] + ".sigstore.json"), sig)
        self.db.execute(
            "INSERT INTO catalog(repo,bucket,alias) VALUES(?,?,?) ON CONFLICT(repo) DO NOTHING",
            (repo, digest(repo.encode())[:2], alias),
        )
        cur = self.db.execute(
            """INSERT INTO evidence(repo,sha,report,bundle,path,scanned,risk,action,outcome,complete,missing)
         VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(report) DO NOTHING""",
            (
                repo,
                sha,
                rh,
                bh,
                path,
                meta["scanned_at"],
                doc["verdict"],
                decision.get("action"),
                decision.get("outcome"),
                int(meta.get("complete") is True),
                json.dumps(decision.get("missing_checks", [])),
            ),
        )
        if cur.rowcount:
            self.db.execute("UPDATE catalog SET dirty=1 WHERE repo=?", (repo,))
        return rh

    def restore(self, vault, manifest):
        """Only restore an independently approved import digest from the private vault."""
        if not re.fullmatch("[0-9a-f]{64}", manifest):
            raise ValueError("expected approved manifest digest")
        doc = json.loads(
            checked(Path(vault) / "imports" / (manifest + ".json"), manifest)
        )
        if doc["orphans"] or any("error" in e for e in doc["reports"].values()):
            raise ValueError("resolve quarantine before staging")
        for name in ("og.png", "CNAME"):
            h = doc["excluded_assets"].get(name)
            if h:
                data = checked(Path(vault) / "objects" / h, h)
                if name == "CNAME" and data.strip() != b"repobeagle.javierbits.com":
                    raise ValueError("unexpected domain")
                if name == "og.png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
                    raise ValueError("invalid social card")
                store(self.out / name, data)
        aliases = {}
        entries = []
        for rel, e in doc["reports"].items():
            objects = Path(vault) / "objects"
            raw = checked(objects / e["report"], e["report"])
            repo, sha = inspect(raw, rel)
            name = legacy(repo)
            if aliases.setdefault(name, repo) != repo:
                raise ValueError("ambiguous legacy URL")
            entries.append((json.loads(raw)["meta"]["scanned_at"], repo, sha, rel, e))
        with self.db:
            for _, repo, sha, rel, e in sorted(entries):
                raw = checked(objects / e["report"], e["report"])
                self._add(
                    repo,
                    sha,
                    raw,
                    checked(objects / e["bundle"], e["bundle"]),
                    rel,
                    legacy(repo),
                )
        return len(entries)

    def observe(self, repo, head, unavailable=False):
        identity(repo)
        revision(head)
        with self.db:
            self.db.execute(
                """INSERT INTO catalog(repo,bucket,head,unavailable) VALUES(?,?,?,?)
                ON CONFLICT(repo) DO UPDATE SET head=excluded.head,unavailable=excluded.unavailable,
                dirty=1,generation=generation+1,chosen=CASE WHEN head=excluded.head THEN chosen END
                WHERE head IS NOT excluded.head OR unavailable!=excluded.unavailable""",
                (repo, digest(repo.encode())[:2], head, int(unavailable)),
            )

    def sync(self, state):
        with self.db:
            row = self.db.execute(
                "SELECT value FROM settings WHERE key='spec'"
            ).fetchone()
            if not row or row[0] != state.spec:
                self.db.execute(
                    "UPDATE catalog SET chosen=NULL,dirty=1,generation=generation+1 WHERE chosen IS NOT NULL"
                )
                self.db.execute(
                    "INSERT OR REPLACE INTO settings VALUES('spec',?)", (state.spec,)
                )
        for row in state.conn.execute("SELECT repo,last_seen_sha FROM repos"):
            self.observe(
                row["repo"],
                row["last_seen_sha"],
                bool(state.get_meta("unavailable:" + row["repo"])),
            )

    def approve(self, state, attempt, expected, raw_dir, key, pub):
        """Stage a reviewed, current, public consumer scan using a separate local test signer."""
        row = state.conn.execute(
            "SELECT * FROM scans WHERE id=? AND spec=?", (attempt, state.spec)
        ).fetchone()
        if not row or row["report_digest"] != expected:
            raise ValueError("unknown attempt or unapproved report")
        repo, sha = row["repo"], row["sha"]
        current = self.db.execute(
            "SELECT * FROM catalog WHERE repo=?", (repo,)
        ).fetchone()
        if not current or current["unavailable"] or current["head"] != sha:
            raise ValueError("outdated or unavailable revision")
        path = (Path(raw_dir) / row["report_path"]).resolve()
        if not path.is_relative_to(Path(raw_dir).resolve()):
            raise ValueError("invalid input path")
        raw = checked(path, expected)
        doc = json.loads(raw)
        if not row["action"] or doc["meta"].get("pii_redacted") is not True:
            raise ValueError("unscoped or unredacted report")
        validate(doc, repo, sha, OUTCOMES.index(row["outcome"]), row["action"])
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.json"
            bundle = Path(td) / "bundle.json"
            report.write_bytes(raw)
            subprocess.run(
                [
                    "cosign",
                    "sign-blob",
                    "--yes",
                    "--key",
                    str(key),
                    "--use-signing-config=false",
                    "--tlog-upload=false",
                    "--bundle",
                    str(bundle),
                    str(report),
                ],
                check=True,
                timeout=60,
            )
            subprocess.run(
                [
                    "cosign",
                    "verify-blob",
                    "--key",
                    str(pub),
                    "--insecure-ignore-tlog=true",
                    "--bundle",
                    str(bundle),
                    str(report),
                ],
                check=True,
                timeout=60,
            )
            sig = bundle.read_bytes()
        with state.conn, self.db:
            state.conn.execute("BEGIN IMMEDIATE")
            latest = state.conn.execute(
                """SELECT MAX(id) FROM scans JOIN repos USING(repo)
              WHERE repo=? AND sha=? AND last_seen_sha=sha AND spec=?""",
                (repo, sha, state.spec),
            ).fetchone()[0]
            if latest != attempt or state.get_meta("unavailable:" + repo):
                raise ValueError("superseded attempt")
            self.db.execute("INSERT INTO releases VALUES(?,?)", (repo, attempt))
            rel = f"evidence/{slug(repo)}/{sha}/{expected}/{digest(sig)}.json"
            self._add(repo, sha, raw, sig, rel)
            if not self.db.execute(
                """UPDATE catalog SET chosen=(SELECT id FROM evidence WHERE report=?),
                dirty=1,generation=generation+1 WHERE repo=? AND head=? AND generation=? AND unavailable=0""",
                (expected, repo, sha, current["generation"]),
            ).rowcount:
                raise ValueError("head changed during signing")

    def render(self, full=False):
        """Render only dirty repositories and corresponding search shards."""
        if full or not (self.out / "manifest.json").exists():
            with self.db:
                self.db.execute("UPDATE catalog SET dirty=1")
                self.db.execute("DELETE FROM chunks")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            dirty = self.db.execute("SELECT * FROM catalog WHERE dirty=1").fetchall()
            pointer = self.out / "manifest.json"
            if not dirty and pointer.exists():
                return 0
            refs = (
                {}
                if full or not pointer.exists()
                else json.loads(pointer.read_bytes())["shards"]
            )
            for row in dirty:
                repo = row["repo"]
                # Completed pages are immutable. Re-read only the tail of a long history.
                sealed = self.db.execute(
                    "SELECT last_id,path FROM chunks WHERE repo=? ORDER BY first_id",
                    (repo,),
                ).fetchall()
                chunks = [e["path"] for e in sealed]
                after = sealed[-1]["last_id"] if sealed else 0
                while True:
                    block = self.db.execute(
                        "SELECT * FROM evidence WHERE repo=? AND id>? ORDER BY id LIMIT 50",
                        (repo, after),
                    ).fetchall()
                    if not block:
                        break
                    data = encode([dict(e) for e in block])
                    name = f"history/{slug(repo)}/{digest(data)}.json"
                    store(self.out / name, data)
                    chunks.append(name)
                    if len(block) < 50:
                        break
                    after = block[-1]["id"]
                    self.db.execute(
                        "INSERT INTO chunks VALUES(?,?,?,?)",
                        (repo, block[0]["id"], after, name),
                    )
                records = self.db.execute(
                    "SELECT * FROM evidence WHERE repo=? ORDER BY id DESC LIMIT 50",
                    (repo,),
                ).fetchall()[::-1]
                status = self.summary(row)
                content = page(status, records[-50:], chunks)
                canonical = f"repo/{slug(repo)}.html"
                atomic(self.out / canonical, content)
                if row["alias"]:
                    atomic(self.out / ("repo/" + row["alias"] + ".html"), content)
            for bucket in sorted({r["bucket"] for r in dirty}):
                data = encode(
                    [
                        self.summary(r)
                        for r in self.db.execute(
                            "SELECT * FROM catalog WHERE bucket=? ORDER BY repo",
                            (bucket,),
                        )
                    ]
                )
                name = "search/" + digest(data) + ".json"
                store(self.out / name, data)
                refs[bucket] = name
            atomic(self.out / "index.html", INDEX.encode())
            atomic(
                self.out / "llms.txt",
                b"RepoBeagle index. Read /manifest.json for search shards and repository pages.\n",
            )
            manifest = encode({"schema": 1, "shards": refs})
            store(self.out / "manifests" / (digest(manifest) + ".json"), manifest)
            atomic(pointer, manifest)
            self.db.execute("UPDATE catalog SET dirty=0")
            return len(dirty)

    def summary(self, row):
        selected = self.db.execute(
            "SELECT * FROM evidence WHERE id=?", (row["chosen"],)
        ).fetchone()
        status = (
            "unavailable"
            if row["unavailable"]
            else ("historical" if not row["head"] else "pending")
        )
        result = {
            "repo": row["repo"],
            "page": "repo/" + slug(row["repo"]) + ".html",
            "head": row["head"],
            "status": status,
        }
        if selected and selected["sha"] == row["head"] and not row["unavailable"]:
            result.update(status="assessed", assessment=dict(selected))
        return result


def page(status, rows, chunks):
    esc = lambda text: html.escape(str(text))
    parts = [
        '<!doctype html><meta charset="utf-8"><title>RepoBeagle history</title><a href="/">All repositories</a>',
        f"<h1>{esc(status['repo'])}</h1><p>Observed revision {esc(status['head'] or 'unknown')} · {esc(status['status'])}</p>",
    ]
    if "assessment" in status:
        a = status["assessment"]
        parts.append(
            f"<p>Current assessment {esc(a['risk'])} · {esc(a['action'])} · {esc(a['outcome'])}</p>"
        )
    parts.append(
        "<h2>Assessment history</h2><p>Results apply only to the listed revision and scan scope.</p>"
    )
    for r in reversed(rows):
        path = esc(r["path"])
        parts.append(
            f"<p>{esc(r['scanned'])} · {esc(r['sha'])} · {esc(r['risk'])} · "
            f"{esc(r['action'] or 'advisory')} {esc(r['outcome'] or '')} · {'complete' if r['complete'] else 'partial'} "
            f'· Missing checks {esc(r["missing"])} · <a href="/{path}">Report</a> · '
            f'<a href="/{path[:-5]}.sigstore.json">Signature</a></p>'
        )
    parts.extend(
        f'<a href="/{name}">History {i + 1}</a> ' for i, name in enumerate(chunks)
    )
    return "\n".join(parts).encode()


INDEX = """<!doctype html><meta charset="utf-8"><title>RepoBeagle staging catalog</title>
<h1>RepoBeagle staging catalog</h1><label>Filter <input id="query"></label><p id="status">Loading catalog…</p><ul id="rows"></ul>
<script>
const input=document.querySelector('#query'), list=document.querySelector('#rows'), msg=document.querySelector('#status');
const read=async p=>{const r=await fetch(p);if(!r.ok)throw Error(p);return r.json()};
(async()=>{
 const items=(await Promise.all(Object.values((await read('manifest.json')).shards).map(read))).flat();
 function render(){list.replaceChildren();let n=0;for(const x of items){
 if(!x.repo.toLowerCase().includes(input.value.toLowerCase()))continue;
 const li=document.createElement('li'), a=document.createElement('a');a.href=x.page;a.textContent=x.repo;
 li.append(a,' · '+x.status+' '+(x.assessment?.risk||''));list.append(li);n++}
 msg.textContent=n+' repositories'}
 input.oninput=render;render()
})().catch(()=>msg.textContent='Catalog unavailable. Retry later.')
</script>"""

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("vault")
    p.add_argument("manifest")
    p.add_argument("out")
    args = p.parse_args()
    publisher = Publisher(Path(args.vault) / "publisher.sqlite3", args.out)
    print("restored", publisher.restore(args.vault, args.manifest))
    print(
        "rendered",
        publisher.render(full=not (Path(args.out) / "manifest.json").exists()),
    )
