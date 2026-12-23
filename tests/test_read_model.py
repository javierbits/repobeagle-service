import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rb_service import publish
from rb_service.pilot import asset
from rb_service.publish import Publisher
from rb_service.sources import legacy, target

REPO = "owner/model"
REPO2 = "owner/other"
A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"


def raw_doc(
    repo=REPO,
    sha=A,
    *,
    verdict="YELLOW",
    outcome="REVIEW",
    action="download",
    complete=True,
    tools=None,
    findings=None,
    weight=None,
):
    decision = {
        "schema": "decision",
        "schema_version": 1,
        "risk": verdict,
        "action": action,
        "outcome": outcome,
        "missing_checks": [] if outcome != "INSUFFICIENT" else ["digest"],
    }
    meta = {
        "target": target(repo),
        "commit": sha,
        "scanned_at": TS,
        "complete": complete,
        "ruleset": "r1",
        "ruleset_version": "1.0.0",
        "profile": "balanced",
        "pii_redacted": True,
        "tools": tools if tools is not None else {"agent": {"ok": True}},
        "action": action,
        "outcome": outcome,
    }
    if weight is not None:
        meta["weight"] = weight
    return {
        "schema": "report",
        "schema_version": 2,
        "version": "9.9.9",
        "verdict": verdict,
        "risk": verdict,
        "action": action,
        "decision": decision,
        "counts": {"critical": 1 if verdict == "RED" else 0, "medium": 1},
        "findings": findings
        if findings is not None
        else [
            {
                "rule": "rule-1",
                "severity": "medium",
                "title": "Suspicious loader",
                "file": "model.py",
                "line": 12,
                "message": "calls exec",
                "implications": "code executes on import",
                "confidence": "high",
                "remediation": "remove the loader",
            }
        ],
        "meta": meta,
    }


class ReadModelTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.out = self.root / "site"
        self.pub = Publisher(self.root / "publisher.sqlite3", self.out)
        self.addCleanup(self.pub.db.close)

    def test_atomic_temp_name_is_narrowly_excludable(self):
        path = self.out / "nested" / "page.html"
        seen = {}
        real_replace = publish.os.replace

        def capture(source, destination):
            seen["name"] = Path(source).name
            return real_replace(source, destination)

        with mock.patch.object(publish.os, "replace", side_effect=capture):
            publish.atomic(path, b"data")
        self.assertRegex(seen["name"], r"^\.rb-publish-.+\.tmp$")
        self.assertEqual(path.read_bytes(), b"data")

    def add_evidence(self, repo=REPO, sha=A, doc=None, *, expiry=None, alias=True):
        doc = doc or raw_doc(repo=repo, sha=sha)
        raw = json.dumps(doc).encode()
        sig = b"sig"
        self.pub.observe(repo, sha)
        path = f"evidence/{'/'.join(__import__('rb_service.sources', fromlist=['identity']).identity(repo))}/{sha}/{hashlib.sha256(raw).hexdigest()}.json"
        self.pub._add(
            repo,
            sha,
            raw,
            sig,
            path,
            alias=legacy(repo) if alias else None,
            expiry=expiry,
        )
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,head=?,unavailable=0,withdrawn=0,"
                "withdrawn_reason=NULL,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, sha, repo),
            )
        return rid

    def view(self, repo=REPO):
        return json.loads(
            (
                self.out
                / f"v1/repos/{'/'.join(__import__('rb_service.sources', fromlist=['identity']).identity(repo))}/latest.json"
            ).read_bytes()
        )

    def test_status_precedence_and_separate_fields(self):
        # unavailable source
        self.pub.observe(REPO2, A, unavailable=True)
        self.pub.render()
        self.assertEqual(self.view(REPO2)["status"], "unavailable")
        self.assertEqual(self.view(REPO2)["availability"], "unavailable")
        self.assertEqual(self.view(REPO2)["visibility"], "public")
        # withdrawn
        self.pub.observe(REPO2, A, unavailable=False)
        self.pub.withdraw(REPO2, "publisher request")
        self.pub.render()
        view = self.view(REPO2)
        self.assertEqual(view["status"], "withdrawn")
        self.assertEqual(view["freshness"], "withdrawn")
        self.assertEqual(view["status_reason"], "publisher request")
        # never resolved (row with no head)
        with self.pub.db:
            self.pub.db.execute(
                "INSERT INTO catalog(repo,bucket,head,unavailable,dirty,provider,host) VALUES(?,?,NULL,0,1,'huggingface','huggingface.co')",
                ("owner/never", hashlib.sha256(b"owner/never").hexdigest()[:2]),
            )
            self.pub.db.execute(
                "INSERT OR IGNORE INTO prefixes(prefix,repo) VALUES(?,?)",
                ("ow", "owner/never"),
            )
        self.pub.render()
        self.assertEqual(self.view("owner/never")["status"], "never_resolved")

        # verified current
        rid = self.add_evidence(REPO, A)
        self.pub.render()
        view = self.view(REPO)
        self.assertEqual(view["status"], "verified_current")
        self.assertEqual(view["freshness"], "current")
        self.assertEqual(view["visibility"], "public")
        self.assertEqual(view["availability"], "available")
        self.assertEqual(len(view["assessments"]), 1)
        a = view["assessments"][0]
        self.assertEqual((a["action"], a["outcome"], a["risk"]), ("download", "REVIEW", "YELLOW"))
        self.assertTrue(a["coverage"]["report_complete"])
        self.assertEqual(view["execution"]["status"], "completed")
        self.assertEqual(view["history"]["latest_sha"], A)
        self.assertEqual(view["history"]["total"], 1)
        self.assertIsNone(view["history"]["page"])

        # Newly observed head is pending even though older revision has evidence.
        self.pub.observe(REPO, B)
        self.pub.render()
        pending = self.view(REPO)
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(pending["status_reason"], "new_head_unassessed")
        self.assertEqual(pending["observed"]["sha"], B)
        self.assertEqual(pending["assessments"], [])
        self.assertEqual(pending["history"]["total"], 1)

        # Expiry makes a current assessment stale and removes it from current.
        self.pub.observe(REPO, A)
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rid, REPO),
            )
        self.pub.render()
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE evidence SET expiry='2020-01-01T00:00:00Z' WHERE id=?", (rid,)
            )
            self.pub.db.execute(
                "UPDATE catalog SET dirty=1,generation=generation+1 WHERE repo=?", (REPO,)
            )
        self.pub.render()
        stale = self.view(REPO)
        self.assertEqual(stale["status"], "stale")
        self.assertEqual(stale["status_reason"], "assessment_expired")
        self.assertEqual(stale["assessments"], [])
        self.assertNotIn(
            "Current assessment", (self.out / "repo/huggingface.co/owner/model.html").read_text()
        )

    def test_partial_review_and_fully_covered_block_are_independent(self):
        partial_doc = raw_doc(
            REPO,
            A,
            outcome="REVIEW",
            verdict="YELLOW",
            tools={"agent": {"ok": True}, "osv": {"ok": False}},
        )
        block_doc = raw_doc(
            REPO2,
            A,
            outcome="BLOCK",
            verdict="RED",
            complete=True,
            tools={"agent": {"ok": True}},
        )
        self.add_evidence(REPO, A, partial_doc)
        self.add_evidence(REPO2, A, block_doc)
        self.pub.render()
        partial = self.view(REPO)
        block = self.view(REPO2)
        self.assertEqual(partial["status"], "verified_current")
        self.assertEqual(partial["assessments"][0]["outcome"], "REVIEW")
        self.assertFalse(partial["assessments"][0]["coverage"]["report_complete"])
        self.assertIn("osv", partial["assessments"][0]["coverage"]["missing_tools"])
        self.assertEqual(block["status"], "verified_current")
        self.assertEqual(block["assessments"][0]["outcome"], "BLOCK")
        self.assertTrue(block["assessments"][0]["coverage"]["report_complete"])

    def test_spec_change_at_fixed_sha_invalidates_current_scope(self):
        self.add_evidence(REPO, A)
        self.pub.render()
        self.assertEqual(self.view(REPO)["status"], "verified_current")
        # Simulate a spec change in the source state via publisher settings.
        with self.pub.db:
            self.pub.db.execute("UPDATE settings SET value='other-spec' WHERE key='spec'")
            self.pub.db.execute(
                "UPDATE catalog SET chosen=NULL,dirty=1,generation=generation+1 WHERE repo=?",
                (REPO,),
            )
        self.pub.render()
        view = self.view(REPO)
        self.assertEqual(view["status"], "pending")
        self.assertEqual(view["status_reason"], "assessment_not_selected")
        self.assertEqual(view["assessments"], [])

    def test_noop_zero_writes_and_single_change_bounded(self):
        self.add_evidence(REPO, A)
        self.add_evidence(REPO2, A)
        self.pub.render()
        self.assertEqual(self.pub.render(), 0)
        self.assertEqual(self.pub.last_stats["files_written"], 0)
        self.assertEqual(self.pub.last_stats["raw_reports_read"], 0)
        before = {
            p.relative_to(self.out).as_posix(): p.stat().st_mtime_ns
            for p in self.out.rglob("*")
            if p.is_file()
        }
        self.assertEqual(self.pub.render(), 0)
        after = {
            p.relative_to(self.out).as_posix(): p.stat().st_mtime_ns
            for p in self.out.rglob("*")
            if p.is_file()
        }
        self.assertEqual(before, after)
        # A single change touches only the affected repo and search shard, and
        # reads only that repo's current raw report.
        self.add_evidence(REPO, B, raw_doc(REPO, B, verdict="RED", outcome="BLOCK"))
        self.pub.render()
        stats = self.pub.last_stats
        self.assertEqual(stats["repos_rendered"], 1)
        self.assertLessEqual(stats["raw_reports_read"], 1)
        self.assertLess(stats["files_written"], 15)
        other_page = self.out / "repo/huggingface.co/owner/other.html"
        self.assertEqual(
            before["repo/huggingface.co/owner/other.html"], other_page.stat().st_mtime_ns
        )
        view = self.view(REPO)
        self.assertEqual(view["observed"]["sha"], B)
        self.assertEqual(view["assessments"][0]["outcome"], "BLOCK")

    def test_prefix_shards_split_and_only_affected_prefix_rewritten(self):
        with mock.patch.object(publish, "SHARD_LIMIT", 2):
            for i in range(5):
                self.add_evidence(f"owner/r{i}", A, raw_doc(f"owner/r{i}", A), alias=False)
            self.add_evidence("zz/model", A, raw_doc("zz/model", A), alias=False)
            self.pub.render()
            index = json.loads((self.out / "v1/search/index.json").read_bytes())
            self.assertIn("ow", index["prefix_map"])
            self.assertEqual(len(index["prefix_map"]["ow"]), 3)
            for shard in index["prefix_map"]["ow"]:
                self.assertLessEqual(len(json.loads((self.out / shard).read_bytes())), 2)
            ow_mtimes = {
                shard: (self.out / shard).stat().st_mtime_ns for shard in index["prefix_map"]["ow"]
            }
            # Change only the zz prefix; ow shards must not be rewritten.
            self.add_evidence(
                "zz/model", B, raw_doc("zz/model", B, verdict="RED", outcome="BLOCK"), alias=False
            )
            self.pub.render()
            index2 = json.loads((self.out / "v1/search/index.json").read_bytes())
            for shard, mtime in ow_mtimes.items():
                self.assertEqual((self.out / shard).stat().st_mtime_ns, mtime)
            self.assertNotEqual(index2["prefix_map"]["zz"], index["prefix_map"]["zz"])
            self.assertEqual(index2["counts"]["repos"], 6)
            self.assertEqual(index2["counts"]["providers"]["huggingface"], 6)

    def test_v1_manifest_routes_and_index_design(self):
        self.add_evidence(REPO, A)
        self.pub.render()
        manifest = json.loads((self.out / "v1/manifest.json").read_bytes())
        self.assertEqual(manifest["schema"], "catalog-manifest")
        self.assertEqual(manifest["schema_version"], 1)
        self.assertIn("latest", manifest["routes"])
        self.assertIn("history", manifest["routes"])
        self.assertNotIn("assessment", manifest["routes"])
        self.assertEqual(manifest["search"], "v1/search/index.json")
        self.assertIn("freshness", manifest)
        self.assertIn("counts", manifest)
        index = (self.out / "index.html").read_text()
        for needle in (
            "RepoBeagle",
            "v1/search/index.json",
            'id="query"',
            'id="provider"',
            'id="risk"',
            'id="status"',
            'id="coverage"',
            'id="reset"',
            'id="catalog-summary"',
            "summaryText",
            "pipeline-meta",
            "k === 'sort' && el.value === 'repo'",
            "v1/manifest.json",
            "v1/index.json",
            "v1/pipeline.json",
            "Install RepoBeagle",
            "Live scanning pipeline",
            'src="icon.png"',
            'property="og:image" content="https://repobeagle.com/og.png"',
            'name="twitter:card" content="summary_large_image"',
            "llms.txt",
            "URLSearchParams",
            "popstate",
            "history.replaceState",
        ):
            self.assertIn(needle, index)
        reduced = index.split("@media (prefers-reduced-motion: reduce) {", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("animation: none !important", reduced)
        self.assertRegex(
            reduced,
            r"#pipeline-active li\.active::after\s*\{[^}]*transform: none;"
            r"[^}]*animation: active-dot",
        )
        self.assertIn("cancelAnimationFrame(sparkRaf)", index)
        self.assertNotIn("http://", index)
        self.assertNotIn("repobeagle-live.pages.dev", index)
        self.assertNotIn("repobeagle-live.pages.dev", publish.HEADERS)
        self.assertIn("stale ", index)
        self.assertIn("same-origin snapshot", index)
        self.assertIn("https://github.com/javierbits/repobeagle", index)
        self.assertTrue((self.out / "og.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_llms_txt_orientates_agents_with_routes_and_semantics(self):
        self.add_evidence(REPO, A)
        self.pub.render()
        text = (self.out / "llms.txt").read_text()
        manifest = json.loads((self.out / "v1/manifest.json").read_bytes())
        self.assertTrue(text.startswith("# RepoBeagle\n"))
        self.assertIn(f"Catalog as of {manifest['as_of']}:", text)
        self.assertIn("1 repositories", text)
        self.assertIn("1 verified_current", text)
        self.assertIn("YELLOW 1", text)
        self.assertIn("REVIEW 1", text)
        for needle in (
            "## How to look up a repository",
            "## Read model routes",
            "## Status values (precedence order)",
            "## Assessment semantics",
            "## Trust and limits",
            "https://repobeagle.com/v1/manifest.json",
            "https://repobeagle.com/v1/index.json",
            "https://repobeagle.com/v1/search/index.json",
            "https://repobeagle.com/v1/repos/{host}/{owner}/{name}/latest.json",
            "https://repobeagle.com/v1/repos/{host}/{owner}/{name}/history/index.json",
            "https://repobeagle.com/repo/{host}/{owner}/{name}.html",
            "https://repobeagle.com/v1/pipeline.json",
            "https://repobeagle-live.pages.dev/pipeline.json",
            "verified_current",
            "pending",
            "stale",
            "unavailable",
            "withdrawn",
            "never_resolved",
            "ALLOW",
            "REVIEW",
            "BLOCK",
            "INSUFFICIENT",
            "cannot",
            "detect poisoned tensors",
            "GREEN is evidence, not proof",
            "https://github.com/javierbits/repobeagle",
        ):
            self.assertIn(needle, text)
        self.assertNotIn("http://", text)

    def test_index_includes_historical_reports_for_pending_heads(self):
        self.add_evidence(REPO, A)
        self.pub.observe(REPO, B)
        self.pub.render()
        doc = json.loads((self.out / "v1/index.json").read_bytes())
        item = next(entry for entry in doc["items"] if entry["repo"] == REPO)
        self.assertEqual(item["status"], "pending")
        self.assertEqual(item["historical"]["sha"], A)
        self.assertEqual(item["historical"]["risk"], "YELLOW")
        self.assertTrue(item["historical"]["path"].endswith(".json"))
        index = (self.out / "index.html").read_text()
        self.assertNotIn("historical reports", index)
        self.assertIn("has historical report", index)
        self.assertIn("x.historical", index)
        self.assertIn("knownRisks", index)
        self.assertIn("lastVerdict", index)
        self.assertIn("indexCounts", index)
        self.assertIn("with a public report", index)
        self.assertIn("reports by latest verdict (one per repository with a report)", index)
        self.assertIn("read('v1/index.json')", index)
        self.assertNotIn(
            "Promise.all([read('v1/index.json'), read('v1/search/index.json')])", index
        )
        self.assertNotIn("repobeagle-live.pages.dev", index)
        self.assertIn("read('v1/pipeline.json')", index)
        self.assertNotIn('id="stat-historical"', index)
        search_index = json.loads((self.out / "v1/search/index.json").read_bytes())
        shard_entries = []
        for path in search_index["prefix_map"][publish.repo_prefix(REPO)]:
            shard_entries.extend(json.loads((self.out / path).read_bytes()))
        entry = next(item for item in shard_entries if item["repo"] == REPO)
        self.assertEqual(entry["status"], "pending")
        self.assertEqual(entry["historical"]["sha"], A)
        self.assertEqual(entry["historical"]["risk"], "YELLOW")
        self.assertEqual(entry["historical"]["status"], "historical")
        page_text = (self.out / "repo/huggingface.co/owner/model.html").read_text()
        self.assertIn("Historical — prior result, not current verification", page_text)
        self.assertIn("YELLOW", page_text)
        self.assertIn("download REVIEW", page_text)
        self.assertIn("Report</a>", page_text)

    def test_report_page_escaping_weights_links_and_crawl(self):
        findings = [
            {
                "rule": "r1",
                "severity": "high",
                "title": "<script>alert(1)</script>",
                "file": "javascript:alert(1)",
                "line": 5,
                "message": "evidence <img src=x onerror=alert(1)>",
                "remediation": "use https://example.org/bad",
            }
        ]
        weight = {
            "format": "gguf",
            "size": "1.2 GB",
            "bytes_inspected": "64 KiB",
            "parsed_metadata": "architecture=qwen",
            "shard_completeness": "1/1",
            "loader_risk": "none",
            "template_risk": "prompt injection candidate",
            "unsupported": "tensor payload",
        }
        doc = raw_doc(REPO, A, findings=findings, weight=weight)
        self.add_evidence(REPO, A, doc)
        self.pub.render()
        html_text = (self.out / "repo/huggingface.co/owner/model.html").read_text()
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertNotIn("<img src=x", html_text)
        self.assertIn("Provider <strong>huggingface</strong>", html_text)
        self.assertNotIn("host <code>huggingface.co</code>", html_text)
        self.assertIn(A, html_text)
        self.assertIn(
            'Current assessment <span class="risk-pill YELLOW">YELLOW</span> <span class="status-pill verified_current">verified_current</span> · download · REVIEW',
            html_text,
        )
        self.assertIn("high", html_text)
        self.assertIn("use https://example.org/bad", html_text)
        self.assertIn("gguf", html_text)
        self.assertIn("64 KiB", html_text)
        self.assertIn(
            "Downloading a file, loading it into a framework and executing repository code are distinct risks",
            html_text,
        )
        self.assertIn("cannot detect poisoned tensors", html_text)
        self.assertIn("Content-Security-Policy", html_text)
        self.assertIn('name="viewport"', html_text)
        self.assertIn("header a,header strong{white-space:nowrap}", html_text)
        self.assertIn("Verification:", html_text)
        # No dangerous URL schemes in href attributes.
        for href in re.findall(r'href="([^"]*)"', html_text):
            self.assertFalse(href.lower().startswith(("javascript:", "data:", "http:", "https:")))
            if not href.startswith("#"):
                self.assertTrue(asset(self.out, href) is not None, href)
        # Crawl all repository pages and index links through the pilot allowlist.
        crawled = 0
        for page in self.out.rglob("*.html"):
            text = page.read_text()
            for href in re.findall(r'href="([^"]+)"', text):
                if href.startswith(("http:", "https:", "javascript:", "data:", "#")):
                    continue
                self.assertIsNotNone(asset(self.out, href), f"{page}: {href}")
                crawled += 1
        self.assertGreater(crawled, 0)
        # v1 JSON has required separated fields.
        view = self.view(REPO)
        for key in (
            "visibility",
            "availability",
            "freshness",
            "status",
            "status_reason",
            "observed",
            "assessments",
            "coverage",
            "execution",
            "history",
            "links",
        ):
            self.assertIn(key, view)
        # Assessment metadata is inline in latest.json; duplicate files are not published.
        self.assertNotIn("api", view["assessments"][0]["evidence"])
        self.assertFalse((self.out / "v1/assessments").exists())

    def test_cli_finding_fields_render_from_public_projection(self):
        finding = {
            "tool": "agent",
            "severity": "high",
            "rule": "r-cli",
            "file": "app.py",
            "line": 7,
            "title": "CLI finding",
            "snippet": "exec(user_input)",
            "meaning": "User input reaches exec",
            "evidence": "source",
            "owner": "code",
        }
        self.add_evidence(REPO, A, raw_doc(findings=[finding]))
        self.pub.render()
        html_text = (self.out / "repo/huggingface.co/owner/model.html").read_text()
        self.assertIn("tool <code>agent</code>", html_text)
        self.assertIn("Evidence:</strong> User input reaches exec", html_text)
        self.assertIn("Snippet:</strong> <code>exec(user_input)</code>", html_text)
        self.assertIn("Evidence tier:</strong> source", html_text)

    def test_public_projection_sanitizes_new_finding_fields(self):
        from rb_service import disclosure

        finding = {
            "tool": "file:///etc/shadow",
            "severity": "high",
            "rule": "r",
            "title": "finding",
            "file": "app.py",
            "line": 1,
            "meaning": "contact alice@example.com",
            "snippet": "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY password=hunter2",
            "evidence": "file:///etc/shadow",
            "owner": "alice@example.com",
        }
        raw = json.dumps(raw_doc(findings=[finding])).encode()
        check = disclosure.disclosure_check(raw)
        self.assertTrue(check["issues"])
        self.assertEqual(check["public_issues"], [])
        public = json.dumps(check["public_document"])
        for leaked in (
            "hunter2",
            "wJalrXUtnFEMI",
            "alice@example.com",
            "file:///etc/shadow",
        ):
            self.assertNotIn(leaked, public)
        self.assertIn("<redacted>", public)
        self.assertIn("<email>", public)
        self.assertIn("<path>", public)

    def test_quoted_prefixed_credentials_and_paths_never_publish(self):
        from rb_service import disclosure
        from rb_service.sources import legacy

        cases = {
            'password="Canary42"': ("<redacted>", ["Canary42"], False),
            '{"token":"Canary42"}': ("{<redacted>}", ["Canary42"], False),
            "DB_PASSWORD=Canary42": ("<redacted>", ["Canary42"], False),
            '{"authorization":"Basic Canary42"}': ("{<redacted>}", ["Canary42"], False),
            '{"token":123456789}': ("{<redacted>}", ["123456789"], False),
            "/workspace/alice/project/key": ("<path>", ["/workspace/alice"], True),
            "path:/workspace/alice/key": ("path:<path>", ["/workspace/alice"], True),
            "/home/alice/my+private.txt": (
                "<path>",
                ["/home/alice", "my+private.txt", "+private.txt"],
                True,
            ),
            "/root/report,confidential.csv": (
                "<path>",
                ["/root/report", ",confidential.csv", "confidential.csv"],
                True,
            ),
            "/Users/Zoë/private.txt": (
                "<path>",
                ["/Users/Zoë", "Zoë", "private.txt"],
                True,
            ),
            "/home/alice/my file.txt": (
                "<path>",
                ["my file.txt", "file.txt"],
                True,
            ),
            "/root/report|confidential.csv": (
                "<path>",
                ["/root/report", "|confidential.csv", "confidential.csv"],
                True,
            ),
            "/home/alice//private.txt": (
                "<path>",
                ["/home/alice", "//private.txt", "private.txt"],
                True,
            ),
            "//home/alice/private.txt": (
                "<path>",
                ["//home/alice", "/home/alice", "private.txt"],
                True,
            ),
            "path://home/alice/private.txt": (
                "path:<path>",
                ["/home/alice", "private.txt"],
                True,
            ),
            "path:///home/alice/private.txt": (
                "path:<path>",
                ["/home/alice", "private.txt"],
                True,
            ),
            "http:/home/alice/private.txt": (
                "http:<path>",
                ["/home/alice", "private.txt"],
                True,
            ),
            "output_https:/home/alice/private.txt": (
                "output_https:<path>",
                ["/home/alice", "private.txt"],
                True,
            ),
            "http://example.org/docs/readme": (
                "http://example.org/docs/readme",
                [],
                True,
            ),
            "https://example.org/docs/readme": (
                "https://example.org/docs/readme",
                [],
                True,
            ),
            "file:///home/alice/Sam's-private.txt": (
                "<path>",
                ["file:///home", "Sam's-private.txt", "private.txt"],
                True,
            ),
            r"C:\Users\alice\key": ("<path>", ["alice"], True),
            r"C:\Program Files\alice\key": ("<path>", ["Program Files"], True),
            r"C:\Program Files\alice\my file.txt": (
                "<path>",
                ["my file.txt", "file.txt"],
                True,
            ),
            r"\\fileserver\share\my file.txt": (
                "<path>",
                ["my file.txt", "file.txt"],
                True,
            ),
            r"C:\Program Files\alice\my (private) file.txt": (
                "<path>",
                ["my (private) file.txt", "(private)", "file.txt"],
                True,
            ),
            r"C:\Users\alice\Sam's private file.txt": (
                "<path>",
                ["Sam's private file.txt", "private file.txt"],
                True,
            ),
            r"\\fileserver\share\Sam's private file.txt": (
                "<path>",
                ["Sam's private file.txt", "private file.txt"],
                True,
            ),
            r"C:\Users\alice\Sam`s private file.txt": (
                "<path>",
                ["Sam`s private file.txt", "private file.txt"],
                True,
            ),
            "alice@example.com": ("<email>", ["alice@example.com"], True),
        }
        for snippet, (expected, leaks, publishable) in cases.items():
            with self.subTest(snippet=snippet), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                out = root / "site"
                pub = Publisher(root / "publisher.sqlite3", out)
                try:
                    finding = {
                        "rule": "r",
                        "severity": "high",
                        "title": "t",
                        "file": "app.py",
                        "line": 1,
                        "snippet": snippet,
                        "message": snippet,
                        "evidence": snippet,
                        "owner": snippet,
                    }
                    doc = raw_doc(findings=[finding])
                    raw = json.dumps(doc).encode()
                    check = disclosure.disclosure_check(raw)
                    self.assertEqual(check["public_issues"], [])
                    public_doc = check["public_document"]
                    public_values = json.dumps(public_doc)
                    for key in ("snippet", "message", "evidence", "owner"):
                        self.assertEqual(public_doc["findings"][0][key], expected)
                    for leak in leaks:
                        self.assertNotIn(leak, public_values)
                    pub.observe(REPO, A)
                    report_digest = hashlib.sha256(raw).hexdigest()
                    path = f"evidence/huggingface.co/owner/model/{A}/{report_digest}.json"
                    if publishable:
                        pub._add(REPO, A, raw, b"sig", path, alias=legacy(REPO))
                        row = pub.db.execute(
                            "SELECT * FROM evidence WHERE report=?", (report_digest,)
                        ).fetchone()
                        with pub.db:
                            pub.db.execute(
                                "UPDATE catalog SET chosen=?,head=?,unavailable=0,withdrawn=0,"
                                "withdrawn_reason=NULL,dirty=1,generation=generation+1 WHERE repo=?",
                                (row["id"], A, REPO),
                            )
                        stored_doc = json.loads((out / row["path"]).read_bytes())
                        stored_values = json.dumps(stored_doc)
                        for key in ("snippet", "message", "evidence", "owner"):
                            self.assertEqual(stored_doc["findings"][0][key], expected)
                        for leak in leaks:
                            self.assertNotIn(leak, stored_values)
                    else:
                        with self.assertRaisesRegex(
                            ValueError,
                            "sensitive fields require a public disclosure derivative",
                        ):
                            pub._add(REPO, A, raw, b"sig", path, alias=legacy(REPO))
                    pub.render(full=True)
                    html_text = (out / "repo/huggingface.co/owner/model.html").read_text()
                    for leak in leaks:
                        self.assertNotIn(leak, html_text)
                    if publishable:
                        escaped = (
                            expected.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                        )
                        self.assertIn(escaped, html_text)
                finally:
                    pub.db.close()

    def test_legacy_public_evidence_with_credentials_is_quarantined(self):
        from rb_service import disclosure

        for sha in (A, B):
            self.add_evidence(
                REPO,
                sha,
                raw_doc(
                    sha=sha,
                    findings=[
                        {
                            "rule": "r",
                            "severity": "high",
                            "title": "t",
                            "file": "app.py",
                            "line": 1,
                            "message": "safe",
                        }
                    ],
                ),
            )
        rows = self.pub.db.execute("SELECT * FROM evidence WHERE repo=?", (REPO,)).fetchall()
        for row in rows:
            stored_path = self.out / row["path"]
            doc = json.loads(stored_path.read_bytes())
            doc["findings"] = [
                {
                    "rule": "r",
                    "severity": "high",
                    "title": "t",
                    "file": "app.py",
                    "line": 1,
                    "snippet": '{"authorization":"Basic Canary42"}',
                }
            ]
            stored_bytes = disclosure.canonical(doc)
            stored_path.write_bytes(stored_bytes)
            with self.pub.db:
                self.pub.db.execute(
                    "UPDATE evidence SET public_digest=? WHERE id=?",
                    (hashlib.sha256(stored_bytes).hexdigest(), row["id"]),
                )
        with self.pub.db:
            self.pub.db.execute(
                "UPDATE catalog SET chosen=?,head=?,dirty=1,generation=generation+1 WHERE repo=?",
                (rows[0]["id"], rows[0]["sha"], REPO),
            )
            self.pub.db.execute("INSERT OR REPLACE INTO settings VALUES('renderer_version','2')")
        self.pub.render()
        for row in rows:
            current = self.pub.db.execute(
                "SELECT * FROM evidence WHERE id=?", (row["id"],)
            ).fetchone()
            self.assertEqual(current["quarantined"], 1)
            self.assertFalse((self.out / row["path"]).exists())
            self.assertTrue((self.pub.quarantine / row["path"]).is_file())
        html_text = (self.out / "repo/huggingface.co/owner/model.html").read_text()
        self.assertNotIn("Canary42", html_text)
        self.assertIn("Awaiting an assessment", html_text)
        self.pub.db.close()
        self.pub = Publisher(self.root / "publisher.sqlite3", self.out)
        self.pub.render()
        self.pub.render(full=True)
        for path in self.out.rglob("*"):
            if path.is_file():
                self.assertNotIn("Canary42", path.read_text(errors="ignore"))

    def test_incremental_render_quarantines_bad_selected_evidence_before_view(self):
        from rb_service import disclosure
        from rb_service.sources import legacy

        for condition in ("missing", "malformed", "digest"):
            with self.subTest(condition=condition), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                out = root / "site"
                pub = Publisher(root / "publisher.sqlite3", out)
                try:
                    pub.observe(REPO, A)
                    doc = raw_doc(
                        findings=[
                            {
                                "rule": "r",
                                "severity": "high",
                                "title": "t",
                                "file": "app.py",
                                "line": 1,
                                "message": "first",
                            }
                        ]
                    )
                    raw = json.dumps(doc).encode()
                    report_digest = hashlib.sha256(raw).hexdigest()
                    path = f"evidence/huggingface.co/owner/model/{A}/{report_digest}.json"
                    pub._add(REPO, A, raw, b"sig", path, alias=legacy(REPO))
                    row = pub.db.execute(
                        "SELECT * FROM evidence WHERE report=?", (report_digest,)
                    ).fetchone()
                    with pub.db:
                        pub.db.execute(
                            "UPDATE catalog SET chosen=?,head=?,dirty=1,generation=generation+1 "
                            "WHERE repo=?",
                            (row["id"], A, REPO),
                        )
                    self.assertEqual(pub.render(full=True), 1)
                    stored_path = out / row["path"]
                    if condition == "missing":
                        stored_path.unlink()
                    elif condition == "malformed":
                        stored_path.write_bytes(b"{bad")
                    else:
                        changed = json.loads(stored_path.read_bytes())
                        changed["findings"][0]["message"] = "changed"
                        stored_path.write_bytes(disclosure.canonical(changed))
                    with pub.db:
                        pub.db.execute(
                            "UPDATE catalog SET dirty=1,generation=generation+1 WHERE repo=?",
                            (REPO,),
                        )
                    self.assertEqual(pub.render(), 1)
                    view = json.loads(
                        (out / "v1/repos/huggingface.co/owner/model/latest.json").read_bytes()
                    )
                    self.assertEqual(view["status"], "pending")
                    self.assertEqual(view["assessments"], [])
                    current = pub.db.execute(
                        "SELECT * FROM evidence WHERE id=?", (row["id"],)
                    ).fetchone()
                    self.assertEqual(current["quarantined"], 1)
                    dirty = pub.db.execute(
                        "SELECT dirty FROM catalog WHERE repo=?", (REPO,)
                    ).fetchone()[0]
                    self.assertEqual(dirty, 0)
                    html_text = (out / "repo/huggingface.co/owner/model.html").read_text()
                    self.assertIn("Awaiting an assessment", html_text)
                    self.assertNotIn("Current assessment", html_text)
                finally:
                    pub.db.close()

    def test_render_does_not_acknowledge_concurrent_observation(self):
        self.add_evidence(REPO, A)
        self.pub.render(full=True)
        other = Publisher(self.root / "publisher.sqlite3", self.out)
        self.addCleanup(other.db.close)
        original_write = self.pub._write
        injected = {"done": False}

        def during_write(path, *args, **kwargs):
            result = original_write(path, *args, **kwargs)
            if not injected["done"] and path.endswith("/latest.json"):
                injected["done"] = True
                other.observe(REPO, B)
            return result

        self.add_evidence(REPO, A, raw_doc(verdict="RED"))
        with mock.patch.object(self.pub, "_write", side_effect=during_write):
            self.assertEqual(self.pub.render(), 1)
        catalog = self.pub.db.execute(
            "SELECT head,dirty,generation FROM catalog WHERE repo=?", (REPO,)
        ).fetchone()
        self.assertEqual(catalog["head"], B)
        self.assertEqual(catalog["dirty"], 1)
        view = json.loads(
            (self.out / "v1/repos/huggingface.co/owner/model/latest.json").read_bytes()
        )
        self.assertEqual(view["observed"]["sha"], A)
        self.assertEqual(view["status"], "verified_current")
        self.assertEqual(self.pub.render(), 1)
        view = json.loads(
            (self.out / "v1/repos/huggingface.co/owner/model/latest.json").read_bytes()
        )
        self.assertEqual(view["observed"]["sha"], B)
        self.assertEqual(view["status"], "pending")
        self.assertEqual(view["assessments"], [])

    def test_tampered_and_conflicting_evidence_fail_closed_without_loss(self):
        from rb_service import disclosure

        self.add_evidence(
            REPO,
            A,
            raw_doc(
                findings=[
                    {
                        "rule": "r",
                        "severity": "high",
                        "title": "t",
                        "file": "app.py",
                        "line": 1,
                        "message": "first",
                    }
                ]
            ),
        )
        row = self.pub.db.execute("SELECT * FROM evidence WHERE repo=?", (REPO,)).fetchone()
        stored_path = self.out / row["path"]
        original = stored_path.read_bytes()
        doc = json.loads(original)
        doc["findings"][0]["message"] = "tampered"
        tampered = disclosure.canonical(doc)
        stored_path.write_bytes(tampered)
        quarantine_path = self.pub.quarantine / row["path"]
        quarantine_path.parent.mkdir(parents=True, exist_ok=True)
        quarantine_path.write_bytes(b"older-quarantine")
        self.pub.render(full=True)
        current = self.pub.db.execute("SELECT * FROM evidence WHERE id=?", (row["id"],)).fetchone()
        self.assertEqual(current["quarantined"], 1)
        self.assertEqual(quarantine_path.read_bytes(), b"older-quarantine")
        conflicts = list(quarantine_path.parent.glob(quarantine_path.name + ".*.conflict*"))
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0].read_bytes(), tampered)
        html_text = (self.out / "repo/huggingface.co/owner/model.html").read_text()
        self.assertNotIn("tampered", html_text)
        self.assertIn("Awaiting an assessment", html_text)

    def test_rehashed_malformed_search_entries_and_empty_index_rebuilt(self):
        self.add_evidence(REPO, A)
        self.pub.render(full=True)
        mutations = [
            ("page", []),
            ("provider", ["test"]),
            ("status", []),
            ("status", {}),
            ("freshness", []),
            ("freshness", {}),
            ("availability", []),
            ("availability", {}),
            ("prefix_dict", None),
            ("empty", None),
        ]
        expected_fields = {
            "repo": REPO,
            "page": "repo/huggingface.co/owner/model.html",
            "provider": "huggingface",
            "host": "huggingface.co",
            "status": "verified_current",
            "freshness": "current",
            "availability": "available",
        }
        for mutation, value in mutations:
            with self.subTest(mutation=mutation, value=value):
                index = json.loads((self.out / "v1/search/index.json").read_bytes())
                shard_path = index["prefix_map"]["ow"][0]
                if mutation in (
                    "page",
                    "provider",
                    "status",
                    "freshness",
                    "availability",
                ):
                    entries = json.loads((self.out / shard_path).read_bytes())
                    entries[0][mutation] = value
                    data = publish.encode(entries)
                    new_path = f"v1/search/{hashlib.sha256(data).hexdigest()}.json"
                    (self.out / new_path).write_bytes(data)
                    index["prefix_map"]["ow"] = [new_path]
                    index["shards"] = {new_path: len(entries)}
                    (self.out / "v1/search/index.json").write_bytes(publish.encode(index))
                elif mutation == "prefix_dict":
                    index["prefix_map"]["ow"] = [{}]
                    (self.out / "v1/search/index.json").write_bytes(publish.encode(index))
                else:
                    index.update(
                        prefix_map={},
                        shards={},
                        counts=self.pub._empty_counts(),
                    )
                    (self.out / "v1/search/index.json").write_bytes(publish.encode(index))
                self.assertEqual(self.pub.render(), 0)
                repaired = json.loads((self.out / "v1/search/index.json").read_bytes())
                self.assertIn("ow", repaired["prefix_map"])
                self.assertEqual(repaired["counts"]["repos"], 1)
                self.assertEqual(repaired["counts"]["verified_current"], 1)
                entries = [
                    entry
                    for path in repaired["prefix_map"]["ow"]
                    for entry in json.loads((self.out / path).read_bytes())
                ]
                self.assertEqual(len(entries), 1)
                for key, expected in expected_fields.items():
                    self.assertEqual(entries[0][key], expected)

    def test_search_shard_digest_counts_and_prefix_tampering_rebuilt(self):
        mutations = ("shard_list", "shard_null", "counts_providers", "prefix_map")
        shas = (A, B)
        for index_number, mutation in enumerate(mutations):
            with self.subTest(mutation=mutation):
                current = shas[index_number % 2]
                following = shas[(index_number + 1) % 2]
                self.add_evidence(REPO, current, raw_doc(sha=current))
                self.pub.render(full=True)
                index = json.loads((self.out / "v1/search/index.json").read_bytes())
                shard_path = index["prefix_map"]["ow"][0]
                if mutation == "shard_list":
                    (self.out / shard_path).write_text("[]")
                elif mutation == "shard_null":
                    (self.out / shard_path).write_text("[null]")
                elif mutation == "counts_providers":
                    index["counts"]["providers"] = []
                    (self.out / "v1/search/index.json").write_text(json.dumps(index))
                else:
                    index["prefix_map"] = {}
                    (self.out / "v1/search/index.json").write_text(json.dumps(index))
                self.assertEqual(self.pub.render(), 0)
                repaired = json.loads((self.out / "v1/search/index.json").read_bytes())
                self.assertIn("ow", repaired["prefix_map"])
                self.assertEqual(repaired["counts"]["repos"], 1)
                self.assertEqual(repaired["counts"]["verified_current"], 1)
                self.add_evidence(REPO, following, raw_doc(sha=following))
                self.assertEqual(self.pub.render(), 1)
                after = json.loads((self.out / "v1/search/index.json").read_bytes())
                self.assertEqual(after["counts"]["repos"], 1)
                self.assertEqual(after["counts"]["verified_current"], 1)
                entries = [
                    entry
                    for path in after["prefix_map"]["ow"]
                    for entry in json.loads((self.out / path).read_bytes())
                ]
                self.assertEqual([entry["repo"] for entry in entries], [REPO])

    def test_projection_handles_other_action_decisions_and_tokenizer_ids(self):
        from rb_service import disclosure

        doc = raw_doc(verdict="YELLOW", outcome="REVIEW", action="download")
        doc["decision"]["decisive_evidence_ids"] = ["external-endpoint@tokenizer.json:1#2"]
        doc["decisions"] = {
            "download": doc["decision"],
            "execute": {
                "schema": "decision",
                "schema_version": 1,
                "action": "execute",
                "outcome": "INSUFFICIENT",
                "risk": "YELLOW",
                "missing_checks": ["digest"],
            },
        }
        doc["meta"]["safety"] = {
            "identity": {"target": target(REPO), "commit": A},
            "request": {"action": "download"},
            "decisions": {
                "download": {
                    "action": "download",
                    "outcome": "REVIEW",
                    "risk": "YELLOW",
                    "subject_digest": "git-sha1:" + A,
                    "missing_checks": [],
                },
                "execute": {
                    "action": "execute",
                    "outcome": "INSUFFICIENT",
                    "risk": "YELLOW",
                    "subject_digest": "git-sha1:" + A,
                    "missing_checks": ["digest"],
                },
            },
        }
        check = disclosure.disclosure_check(json.dumps(doc).encode())
        self.assertEqual(check["issues"], [])
        self.assertEqual(check["public_issues"], [])
        self.assertTrue(check["ok"])

    def test_redacted_public_derivative_can_be_stored_by_approval(self):
        from rb_service import disclosure

        doc = raw_doc(findings=[{"snippet": "password=Canary42"}])
        raw = json.dumps(doc).encode()
        report_digest = hashlib.sha256(raw).hexdigest()
        path = f"evidence/huggingface.co/owner/model/{A}/{report_digest}.json"
        self.pub.observe(REPO, A)
        self.pub._add(REPO, A, raw, b"sig", path, redacted_ok=True)
        row = self.pub.db.execute(
            "SELECT * FROM evidence WHERE report=?", (report_digest,)
        ).fetchone()
        stored = (self.out / row["path"]).read_bytes()
        self.assertNotIn(b"Canary42", stored)
        self.assertIn(b"<redacted>", stored)
        self.assertEqual(disclosure.sensitive_field_scan(stored), [])
        public, _ = self.pub._public_report(row)
        self.assertNotIn("Canary42", json.dumps(public))

    def test_evidence_update_invalidates_sealed_history_chunks(self):
        self.add_evidence(REPO, A)
        self.pub.render(full=True)
        with self.pub.db:
            self.pub.db.execute(
                "INSERT OR REPLACE INTO chunks(repo,first_id,last_id,path,count) VALUES(?,?,?,?,?)",
                (REPO, 1, 1, "history/fake.json", 1),
            )
        raw = json.dumps(raw_doc()).encode()
        new_path = f"evidence/huggingface.co/owner/model/{A}/updated.json"
        with self.pub.db:
            self.pub._add(
                REPO,
                A,
                raw,
                b"sig2",
                new_path,
                expiry="2026-12-18T00:00:00Z",
            )
        self.assertEqual(
            self.pub.db.execute("SELECT count(*) FROM chunks WHERE repo=?", (REPO,)).fetchone()[0],
            0,
        )

    def test_corrupt_search_shard_rebuilds_all_prefixes(self):
        other = "alpha/one"
        self.add_evidence(REPO, A)
        self.add_evidence(other, A, raw_doc(repo=other, sha=A))
        self.pub.render(full=True)
        index = json.loads((self.out / "v1/search/index.json").read_bytes())
        old_shard = index["prefix_map"]["al"][0]
        (self.out / old_shard).write_text("{bad")
        self.add_evidence(other, B, raw_doc(repo=other, sha=B))
        self.assertEqual(self.pub.render(), 1)
        rebuilt = json.loads((self.out / "v1/search/index.json").read_bytes())
        self.assertIn("al", rebuilt["prefix_map"])
        self.assertIn("ow", rebuilt["prefix_map"])
        for paths in rebuilt["prefix_map"].values():
            for path in paths:
                self.assertIsInstance(json.loads((self.out / path).read_bytes()), list)
        self.assertEqual(rebuilt["counts"]["verified_current"], 2)

    def test_expired_evidence_counts_pending_and_marks_once(self):
        from datetime import UTC, datetime

        expiry = "2026-12-17T10:00:01Z"
        self.add_evidence(REPO, A, expiry=expiry)
        after = datetime(2026, 12, 17, 10, 0, 2, tzinfo=UTC).timestamp()
        self.assertEqual(self.pub.render(full=True, now=after), 1)
        index = json.loads((self.out / "v1/search/index.json").read_bytes())
        self.assertEqual(index["counts"]["verified_current"], 0)
        self.assertEqual(index["counts"]["pending"], 1)
        shard_path = index["prefix_map"]["ow"][0]
        entries = json.loads((self.out / shard_path).read_bytes())
        self.assertEqual(entries[0]["status"], "stale")
        for key in ("assessment", "risk", "outcome", "action", "complete"):
            self.assertNotIn(key, entries[0])
        self.assertEqual(self.pub.render(now=after), 0)

    def test_malformed_search_index_shapes_are_rebuilt(self):
        self.add_evidence(REPO, A)
        self.pub.render(full=True)
        for malformed in (
            "[]",
            "null",
            json.dumps({"prefix_map": "ab", "shards": {}, "counts": {}}),
            json.dumps({"prefix_map": ["ow"], "shards": {}, "counts": {}}),
            json.dumps({"shards": {}, "counts": {}}),
        ):
            (self.out / "v1/search/index.json").write_text(malformed)
            self.assertEqual(self.pub.render(), 0)
            repaired = json.loads((self.out / "v1/search/index.json").read_bytes())
            self.assertIn("ow", repaired["prefix_map"])
            self.assertTrue(repaired["counts"]["verified_current"] == 1)

    def test_corrupt_unaffected_shard_is_repaired_on_noop(self):
        self.add_evidence(REPO, A)
        self.add_evidence("alpha/one", A, raw_doc(repo="alpha/one", sha=A))
        self.pub.render(full=True)
        index = json.loads((self.out / "v1/search/index.json").read_bytes())
        old_shard = index["prefix_map"]["al"][0]
        (self.out / old_shard).write_text("{bad")
        self.assertEqual(self.pub.render(), 0)
        repaired = json.loads((self.out / "v1/search/index.json").read_bytes())
        for paths in repaired["prefix_map"].values():
            for path in paths:
                self.assertIsInstance(json.loads((self.out / path).read_bytes()), list)

    def test_missing_v1_manifest_and_search_index_are_repaired(self):
        self.add_evidence(REPO, A)
        self.pub.render(full=True)
        (self.out / "v1/search/index.json").unlink()
        self.assertEqual(self.pub.render(), 0)
        self.assertTrue((self.out / "v1/search/index.json").is_file())
        (self.out / "v1/search/index.json").write_text("{bad")
        self.assertEqual(self.pub.render(), 0)
        rebuilt = json.loads((self.out / "v1/search/index.json").read_bytes())
        self.assertIn("ow", rebuilt["prefix_map"])
        (self.out / "v1/manifest.json").unlink()
        self.assertEqual(self.pub.render(), 0)
        self.assertTrue((self.out / "v1/manifest.json").is_file())

    def test_backfilled_prefix_marks_repo_dirty(self):
        self.add_evidence(REPO, A)
        self.pub.render(full=True)
        with self.pub.db:
            self.pub.db.execute("DELETE FROM prefixes WHERE repo=?", (REPO,))
            self.pub.db.execute("UPDATE catalog SET dirty=0 WHERE repo=?", (REPO,))
        second = Publisher(self.root / "publisher.sqlite3", self.out)
        try:
            self.assertEqual(second.render(), 1)
        finally:
            second.db.close()

    def test_pending_page_has_next_step_and_no_current_assessment(self):
        self.pub.observe(REPO, A)
        self.pub.render()
        text = (self.out / "repo/huggingface.co/owner/model.html").read_text()
        self.assertIn("Awaiting an assessment", text)
        self.assertNotIn("Current assessment YELLOW", text)
        self.assertIn("Next step:", text)


if __name__ == "__main__":
    unittest.main()
