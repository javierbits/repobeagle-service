import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from api import service
from rb_service import catalog_projection as cp
from rb_service.publish import Publisher
from rb_service.sources import identity, legacy, target
from rb_service.sqlcompat import DBError, apply_migrations, connect_sqlite, parse_mysql_dsn

ROOT = Path(__file__).resolve().parent.parent
NOW = 1_797_508_800.0  # 2026-12-17T12:00:00Z
NOW_ISO = "2026-12-17T12:00:00Z"
SCANNED = "2026-12-17T10:00:00Z"
FUTURE = "2027-01-01T00:00:00Z"
EXPIRED = "2020-01-01T00:00:00Z"
A = "a" * 40
B = "b" * 40
REPO = "owner/model"
PARTIAL = "owner/partial"
BLOCK = "owner/block"
PENDING = "owner/pending"
WITHDRAWN = "owner/withdrawn"
UNAVAILABLE = "owner/unavailable"
STALE = "owner/stale"
NEVER = "owner/never"
HISTORY = "owner/history"
GITHUB = "owner@github.com/tool"


def raw_doc(
    repo=REPO,
    sha=A,
    *,
    verdict="YELLOW",
    outcome="REVIEW",
    action="download",
    tools=None,
    scanned_at=SCANNED,
    marker="clean",
):
    return {
        "schema": "report",
        "schema_version": 2,
        "version": "9.9.9",
        "verdict": verdict,
        "risk": verdict,
        "action": action,
        "decision": {
            "schema": "decision",
            "schema_version": 1,
            "risk": verdict,
            "action": action,
            "outcome": outcome,
            "missing_checks": [],
        },
        "counts": {"critical": 1 if verdict == "RED" else 0, "medium": 1},
        "findings": [
            {
                "rule": "rule-1",
                "severity": "medium",
                "title": f"Suspicious loader {marker}",
                "file": "model.py",
                "line": 12,
                "message": "calls exec",
                "remediation": "remove the loader",
            }
        ],
        "meta": {
            "target": target(repo),
            "commit": sha,
            "scanned_at": scanned_at,
            "complete": True,
            "ruleset": "r1",
            "ruleset_version": "1.0.0",
            "profile": "balanced",
            "pii_redacted": True,
            "tools": tools if tools is not None else {"agent": {"ok": True}},
            "action": action,
            "outcome": outcome,
        },
    }


class ApiFixture:
    def __init__(self, root: Path):
        self.root = root
        self.site = root / "site"
        self.publisher_db = root / "publisher.sqlite3"
        self.pub = Publisher(self.publisher_db, self.site)

    def add(
        self,
        repo,
        sha,
        doc=None,
        *,
        expiry=None,
        path_kind="evidence",
        select=True,
    ):
        doc = doc or raw_doc(repo=repo, sha=sha)
        raw = json.dumps(doc, sort_keys=True).encode()
        sig = b"sig-" + sha.encode()
        self.pub.observe(repo, sha)
        if path_kind == "evidence":
            rel = (
                f"evidence/{'/'.join(identity(repo))}/{sha}/{hashlib.sha256(raw).hexdigest()}.json"
            )
        else:
            rel = f"results/{repo}/{sha}.json"
        self.pub._add(repo, sha, raw, sig, rel, alias=legacy(repo), expiry=expiry)
        rid = self.pub.db.execute(
            "SELECT id FROM evidence WHERE report=?", (hashlib.sha256(raw).hexdigest(),)
        ).fetchone()[0]
        if select:
            with self.pub.db:
                self.pub.db.execute(
                    "UPDATE catalog SET chosen=?,head=?,unavailable=0,withdrawn=0,"
                    "withdrawn_reason=NULL,dirty=1,generation=generation+1 WHERE repo=?",
                    (rid, sha, repo),
                )
        self.pub.db.commit()
        return rid

    def pipeline(self):
        path = self.site / "v1" / "pipeline.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "schema": "pipeline",
                    "schema_version": 1,
                    "as_of": NOW_ISO,
                    "counts": {
                        "queued": 2,
                        "in_progress": 1,
                        "failed": 7,
                        "public_repositories": 3,
                    },
                    "in_progress": [
                        {
                            "repo": REPO,
                            "sha": A,
                            "claimed_at": NOW_ISO,
                            "expires": FUTURE,
                            "lease": "secret-lease",
                            "priority": 1,
                            "when": NOW_ISO,
                        }
                    ],
                    "queued": [
                        {
                            "repo": PENDING,
                            "sha": A,
                            "enqueued_at": NOW_ISO,
                            "priority": 0,
                            "when": NOW_ISO,
                        },
                        {
                            "repo": PARTIAL,
                            "sha": A,
                            "enqueued_at": NOW_ISO,
                            "priority": 0,
                            "when": NOW_ISO,
                        },
                    ],
                    "recent": [],
                }
            ),
            encoding="utf-8",
        )

    def close(self):
        self.pub.db.close()


class ApiServiceTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.fixture = ApiFixture(self.root)
        self.addCleanup(self.fixture.close)
        self._build_fixture()
        self.fixture.pipeline()
        self.conn = connect_sqlite()
        self.addCleanup(self.conn.close)
        self.result = cp.project(self.fixture.publisher_db, self.fixture.site, self.conn, now=NOW)
        self.assertTrue(self.result["ok"])

    def _build_fixture(self):
        f = self.fixture
        f.add(REPO, A, raw_doc(REPO, A), expiry=FUTURE)
        f.add(
            PARTIAL,
            A,
            raw_doc(
                PARTIAL,
                A,
                tools={"agent": {"ok": True}, "osv": {"ok": False}},
            ),
            expiry=FUTURE,
        )
        f.add(BLOCK, A, raw_doc(BLOCK, A, verdict="RED", outcome="BLOCK"), expiry=FUTURE)
        f.add(PENDING, A, raw_doc(PENDING, A), expiry=FUTURE)
        f.pub.observe(PENDING, B)
        f.add(WITHDRAWN, A, raw_doc(WITHDRAWN, A), expiry=FUTURE)
        f.pub.withdraw(WITHDRAWN, "publisher request")
        f.pub.observe(UNAVAILABLE, A, unavailable=True)
        f.add(STALE, A, raw_doc(STALE, A), expiry=EXPIRED)
        with f.pub.db:
            f.pub.db.execute(
                "INSERT INTO catalog(repo,bucket,head,chosen,unavailable,withdrawn,dirty) "
                "VALUES(?,?,NULL,NULL,0,0,1)",
                (NEVER, hashlib.sha256(NEVER.encode()).hexdigest()[:2]),
            )
            f.pub.db.execute(
                "INSERT OR IGNORE INTO prefixes(prefix,repo) VALUES(?,?)",
                ("ow", NEVER),
            )
        f.add(GITHUB, A, raw_doc(GITHUB, A), expiry=FUTURE)
        # A raw-path historical report must never appear in the API.
        f.add(REPO, A, raw_doc(REPO, A, marker="secret-raw-marker"), path_kind="raw", select=False)
        raw_path = f.site / "results" / REPO / f"{A}.json"
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_text('{"secret":"raw-report-secret"}', encoding="utf-8")
        # History with enough entries to test bounded pagination.
        for index in range(5):
            sha = f"{index + 1:040x}"
            scanned = f"2026-12-1{index + 1}T10:00:00Z"
            f.add(
                HISTORY,
                sha,
                raw_doc(HISTORY, sha, scanned_at=scanned, marker=f"history-{index}"),
                expiry=FUTURE,
            )

    def request(self, method, path, query="", headers=None, conn=None, now=NOW):
        return service.handle(
            self.conn if conn is None else conn,
            method,
            path,
            query,
            headers or {},
            now=now,
        )

    def body(self, response):
        self.assertIsNotNone(response.body)
        return json.loads(response.body)

    def test_repository_lookup_statuses_and_compatibility_shape(self):
        response = self.request("GET", f"/v1/repos/huggingface.co/{REPO}/latest.json")
        self.assertEqual(response.status, 200)
        self.assertIn("ETag", response.headers)
        self.assertIn("no-cache", response.headers["Cache-Control"])
        view = self.body(response)
        self.assertEqual(view["schema"], "repo-view")
        self.assertEqual(view["status"], "verified_current")
        self.assertEqual(view["freshness"], "current")
        self.assertEqual(view["assessments"][0]["outcome"], "REVIEW")
        self.assertEqual(view["assessments"][0]["coverage"]["missing_tools"], [])
        self.assertTrue(view["assessments"][0]["coverage"]["report_complete"])
        self.assertEqual(view["history"]["total"], 1)
        # Raw-path historical evidence was not imported into the API.
        self.assertTrue(
            all(
                assessment["evidence"]["path"].startswith("evidence/")
                for assessment in view["assessments"]
            )
        )
        # Partial REVIEW remains verified_current with partial coverage.
        partial = self.body(self.request("GET", f"/v1/repos/huggingface.co/{PARTIAL}/latest.json"))
        self.assertEqual(partial["status"], "verified_current")
        self.assertFalse(partial["assessments"][0]["coverage"]["report_complete"])
        self.assertEqual(partial["assessments"][0]["coverage"]["missing_tools"], ["osv"])
        # Covered BLOCK is independent of partial coverage.
        block = self.body(self.request("GET", f"/v1/repos/huggingface.co/{BLOCK}/latest.json"))
        self.assertEqual(block["status"], "verified_current")
        self.assertEqual(block["assessments"][0]["outcome"], "BLOCK")
        # Pending, withdrawn, unavailable, stale and never_resolved precedence.
        pending = self.body(self.request("GET", f"/v1/repos/huggingface.co/{PENDING}/latest.json"))
        self.assertEqual(pending["status"], "pending")
        self.assertEqual(pending["status_reason"], "new_head_unassessed")
        self.assertEqual(pending["observed"]["sha"], B)
        self.assertEqual(pending["assessments"], [])
        withdrawn = self.body(
            self.request("GET", f"/v1/repos/huggingface.co/{WITHDRAWN}/latest.json")
        )
        self.assertEqual(withdrawn["status"], "withdrawn")
        self.assertEqual(withdrawn["availability"], "withdrawn")
        self.assertEqual(withdrawn["status_reason"], "publisher request")
        unavailable = self.body(
            self.request("GET", f"/v1/repos/huggingface.co/{UNAVAILABLE}/latest.json")
        )
        self.assertEqual(unavailable["status"], "unavailable")
        stale = self.body(self.request("GET", f"/v1/repos/huggingface.co/{STALE}/latest.json"))
        self.assertEqual(stale["status"], "stale")
        self.assertEqual(stale["status_reason"], "assessment_expired")
        self.assertEqual(stale["assessments"], [])
        never = self.body(self.request("GET", f"/v1/repos/huggingface.co/{NEVER}/latest.json"))
        self.assertEqual(never["status"], "never_resolved")
        # GitHub canonical key works through host/owner/name path.
        github = self.body(self.request("GET", "/v1/repos/github.com/owner/tool/latest.json"))
        self.assertEqual(github["repository"], GITHUB)
        self.assertEqual(github["provider"], "github")
        # Unknown/malformed repository paths are 404.
        self.assertEqual(
            self.request("GET", "/v1/repos/huggingface.co/owner/missing/latest.json").status,
            404,
        )
        self.assertEqual(
            self.request("GET", "/v1/repos/evil.example/owner/model/latest.json").status,
            404,
        )

    def test_exact_commit_public_fields_and_never_raw(self):
        response = self.request("GET", f"/v1/repos/huggingface.co/{REPO}/commits/{A}")
        self.assertEqual(response.status, 200)
        commit = self.body(response)
        self.assertEqual(commit["schema"], "repo-commit")
        self.assertEqual(commit["revision"], A)
        self.assertTrue(commit["is_head"])
        self.assertEqual(commit["status"], "verified_current")
        assessment = commit["assessments"][0]
        self.assertEqual(assessment["findings"][0]["title"], "Suspicious loader clean")
        self.assertNotIn("secret-raw-marker", response.body.decode())
        self.assertNotIn("raw-report-secret", response.body.decode())
        self.assertTrue(assessment["evidence"]["path"].startswith("evidence/"))
        # Pending, stale and withdrawn commit states preserve semantics.
        pending = self.body(self.request("GET", f"/v1/repos/huggingface.co/{PENDING}/commits/{B}"))
        self.assertEqual(pending["status"], "pending")
        stale = self.body(self.request("GET", f"/v1/repos/huggingface.co/{STALE}/commits/{A}"))
        self.assertEqual(stale["status"], "stale")
        self.assertEqual(stale["assessments"], [])
        withdrawn = self.body(
            self.request("GET", f"/v1/repos/huggingface.co/{WITHDRAWN}/commits/{A}")
        )
        self.assertEqual(withdrawn["status"], "withdrawn")
        self.assertEqual(withdrawn["assessments"], [])
        # Invalid/unknown revision handling.
        self.assertEqual(
            self.request("GET", f"/v1/repos/huggingface.co/{REPO}/commits/not-a-sha").status,
            400,
        )
        self.assertEqual(
            self.request("GET", f"/v1/repos/huggingface.co/{REPO}/commits/{'f' * 40}").status,
            404,
        )
        # A pending head keeps prior evidence visible and explicitly historical.
        pending_commit = self.body(
            self.request("GET", f"/v1/repos/huggingface.co/{PENDING}/commits/{A}")
        )
        self.assertEqual(pending_commit["status"], "pending")
        self.assertEqual(pending_commit["assessments"][0]["status"], "historical")
        self.assertTrue(pending_commit["assessments"][0]["historical"])
        self.assertFalse(pending_commit["assessments"][0]["current"])
        self.assertEqual(pending_commit["assessments"][0]["risk"], "YELLOW")
        pending_history = self.body(
            self.request("GET", f"/v1/repos/huggingface.co/{PENDING}/history/index.json")
        )
        self.assertEqual(pending_history["pages"][0]["entries"][0]["status"], "historical")
        self.assertFalse(pending_history["pages"][0]["entries"][0]["current"])
        search = self.body(self.request("GET", "/v1/search", "q=owner/pending&limit=10"))
        self.assertEqual(search["items"][0]["historical"]["sha"], A)
        self.assertEqual(search["items"][0]["historical"]["status"], "historical")
        withdrawn_search = self.body(
            self.request("GET", "/v1/search", "q=owner/withdrawn&limit=10")
        )
        self.assertNotIn("historical", withdrawn_search["items"][0])

    def test_history_pagination_and_ordering(self):
        base = f"/v1/repos/huggingface.co/{HISTORY}/history/index.json"
        first = self.request("GET", base, "page=1&limit=2")
        self.assertEqual(first.status, 200)
        page1 = self.body(first)
        self.assertEqual(page1["schema"], "repo-history")
        self.assertEqual(page1["total"], 5)
        self.assertEqual(page1["page_size"], 2)
        self.assertEqual(page1["page"], 1)
        self.assertEqual(page1["pages"][0]["count"], 2)
        self.assertTrue(page1["has_more"])
        self.assertEqual(page1["next_page"], 2)
        # Newest scanned revision first.
        self.assertEqual(page1["pages"][0]["entries"][0]["sha"], f"{5:040x}")
        self.assertEqual(page1["pages"][0]["entries"][1]["sha"], f"{4:040x}")
        self.assertTrue(
            all(entry["path"].startswith("evidence/") for entry in page1["pages"][0]["entries"])
        )
        self.assertTrue(page1["pages"][0]["entries"][0]["current"])
        self.assertEqual(page1["pages"][0]["entries"][0]["status"], "verified_current")
        self.assertFalse(page1["pages"][0]["entries"][1]["current"])
        self.assertEqual(page1["pages"][0]["entries"][1]["status"], "historical")
        page3 = self.body(self.request("GET", base, "page=3&limit=2"))
        self.assertEqual(page3["pages"][0]["count"], 1)
        self.assertFalse(page3["has_more"])
        self.assertIsNone(page3["next_page"])
        self.assertEqual(page3["pages"][0]["entries"][0]["sha"], f"{1:040x}")
        # Limits and unknown query parameters.
        self.assertEqual(self.request("GET", base, "limit=101").status, 400)
        self.assertEqual(self.request("GET", base, "page=0").status, 400)
        self.assertEqual(self.request("GET", base, "page=1001").status, 400)
        self.assertEqual(self.request("GET", base, "limit=abc").status, 400)
        self.assertEqual(self.request("GET", base, "secret=1").status, 400)
        self.assertEqual(self.request("GET", base, "page=1&page=2").status, 400)

    def test_bounded_search_index_and_manifest(self):
        search = self.request("GET", "/v1/search", "q=owner/&limit=3")
        self.assertEqual(search.status, 200)
        data = self.body(search)
        self.assertEqual(data["schema"], "search-results")
        self.assertEqual(data["limit"], 3)
        self.assertEqual(len(data["items"]), 3)
        self.assertTrue(data["has_more"])
        self.assertEqual(data["next_offset"], 3)
        # Page two is deterministic and disjoint.
        page2 = self.body(self.request("GET", "/v1/search", "q=owner/&limit=3&offset=3"))
        self.assertFalse({i["repo"] for i in data["items"]} & {i["repo"] for i in page2["items"]})
        # Filters.
        partial = self.body(self.request("GET", "/v1/search", f"q={PARTIAL}&coverage=partial"))
        self.assertEqual([item["repo"] for item in partial["items"]], [PARTIAL])
        pending = self.body(self.request("GET", "/v1/search", "status=pending"))
        self.assertEqual({item["repo"] for item in pending["items"]}, {PENDING})
        github = self.body(self.request("GET", "/v1/search", "provider=github"))
        self.assertEqual([item["repo"] for item in github["items"]], [GITHUB])
        risk = self.body(self.request("GET", "/v1/search", "risk=RED"))
        self.assertEqual([item["repo"] for item in risk["items"]], [BLOCK])
        sorted_desc = self.body(self.request("GET", "/v1/search", "q=owner/&sort=-repo&limit=100"))
        repos = [item["repo"] for item in sorted_desc["items"]]
        self.assertEqual(repos, sorted(repos, reverse=True))
        # Search requires a query or filter; limits and malformed params reject.
        self.assertEqual(self.request("GET", "/v1/search", "").status, 400)
        self.assertEqual(self.request("GET", "/v1/search", "q=owner/&limit=101").status, 400)
        self.assertEqual(self.request("GET", "/v1/search", "q=owner/&offset=10001").status, 400)
        self.assertEqual(self.request("GET", "/v1/search", "status=bogus").status, 400)
        self.assertEqual(self.request("GET", "/v1/search", "q=" + "a" * 129).status, 400)
        self.assertEqual(self.request("GET", "/v1/search", "q=owner/&unknown=1").status, 400)
        # Bounded index endpoint.
        index = self.body(self.request("GET", "/v1/index.json", "limit=2&offset=0"))
        self.assertEqual(index["schema"], "catalog-index")
        self.assertEqual(len(index["items"]), 2)
        self.assertTrue(index["has_more"])
        self.assertEqual(self.request("GET", "/v1/index.json", "limit=501").status, 400)
        # Manifest counts and freshness.
        manifest = self.body(self.request("GET", "/v1/manifest.json"))
        self.assertEqual(manifest["schema"], "catalog-manifest")
        self.assertIn("commit", manifest["routes"])
        self.assertIn("search", manifest["routes"])
        counts = manifest["counts"]
        self.assertEqual(counts["repos"], 10)
        self.assertEqual(counts["verified_current"], 5)
        self.assertEqual(counts["pending"], 2)  # pending + stale
        self.assertEqual(counts["withdrawn"], 1)
        self.assertEqual(counts["unavailable"], 1)
        self.assertEqual(counts["never_resolved"], 1)
        self.assertEqual(counts["partial"], 1)
        self.assertEqual(counts["providers"], {"github": 1, "huggingface": 9})
        self.assertEqual(manifest["freshness"]["as_of"], manifest["as_of"])

    def test_pipeline_public_allowlist_and_limits(self):
        response = self.request("GET", "/v1/pipeline.json")
        self.assertEqual(response.status, 200)
        pipeline = self.body(response)
        self.assertEqual(pipeline["schema"], "pipeline")
        self.assertNotIn("failed", pipeline["counts"])
        self.assertEqual(pipeline["in_progress"][0]["repo"], REPO)
        for forbidden in ("expires", "lease", "attempts", "failure", "secret-lease"):
            self.assertNotIn(forbidden, response.body.decode())
        limited = self.body(self.request("GET", "/v1/pipeline.json", "limit=1"))
        self.assertEqual(len(limited["queued"]), 1)
        self.assertTrue(limited["truncated"])
        self.assertEqual(self.request("GET", "/v1/pipeline.json", "limit=101").status, 400)
        self.assertEqual(self.request("GET", "/v1/pipeline.json", "limit=0").status, 400)

    def test_cache_validators_health_ready_and_errors(self):
        path = f"/v1/repos/huggingface.co/{REPO}/latest.json"
        first = self.request("GET", path)
        etag = first.headers["ETag"]
        cached = self.request("GET", path, headers={"If-None-Match": etag})
        self.assertEqual(cached.status, 304)
        self.assertIsNone(cached.body)
        self.assertEqual(cached.headers["ETag"], etag)
        # HEAD has headers and no body.
        head = self.request("HEAD", path)
        self.assertEqual(head.status, 200)
        self.assertIsNone(head.body)
        self.assertEqual(head.headers["ETag"], etag)
        # Cache epoch invalidation changes the validator.
        with self.conn.transaction():
            self.conn.execute("UPDATE catalog_state SET cache_epoch=cache_epoch+1 WHERE id=1")
        changed = self.request("GET", path, headers={"If-None-Match": etag})
        self.assertEqual(changed.status, 200)
        self.assertNotEqual(changed.headers["ETag"], etag)
        # Health and readiness.
        health = self.request("GET", "/healthz")
        self.assertEqual(health.status, 200)
        self.assertEqual(health.headers["Cache-Control"], "no-store")
        self.assertNotIn("ETag", health.headers)
        self.assertEqual(self.body(health), {"ok": True, "live": True})
        ready = self.request("GET", "/readyz")
        self.assertEqual(ready.status, 200)
        self.assertTrue(self.body(ready)["ready"])
        self.assertEqual(ready.headers["Cache-Control"], "no-store")
        # Empty migrated database is not ready.
        empty = connect_sqlite()
        self.addCleanup(empty.close)
        apply_migrations(empty, cp.MIGRATIONS_DIR)
        not_ready = self.request("GET", "/readyz", conn=empty)
        self.assertEqual(not_ready.status, 503)
        self.assertFalse(self.body(not_ready)["ready"])
        self.assertEqual(self.request("GET", "/v1/manifest.json", conn=empty).status, 503)
        # Private/control routes, traversal and unsupported methods are denied.
        for private in (
            "/pilot",
            "/internal/queue",
            "/v1/control",
            "/raw/secret.json",
            "/reports/x",
            "/v1/queue",
            "/leases",
            "/v1/admin/state",
            "/v1/repos/huggingface.co/owner/model/raw",
            "/v1/repos/../secret",
        ):
            response = self.request("GET", private)
            self.assertEqual(response.status, 404, private)
            self.assertEqual(self.body(response)["error"], "not_found")
        self.assertEqual(self.request("POST", path).status, 405)
        self.assertEqual(self.request("GET", "/v1/unknown").status, 404)
        self.assertEqual(self.request("GET", "/v1/manifest.json", "x=1").status, 400)

    def test_no_raw_or_private_markers_in_any_public_response(self):
        paths = [
            "/v1/manifest.json",
            "/v1/index.json?limit=100",
            "/v1/search?q=owner/&limit=100",
            "/v1/pipeline.json",
            f"/v1/repos/huggingface.co/{REPO}/latest.json",
            f"/v1/repos/huggingface.co/{REPO}/commits/{A}",
            f"/v1/repos/huggingface.co/{HISTORY}/history/index.json?limit=100",
        ]
        for path in paths:
            if "?" in path:
                route, query = path.split("?", 1)
            else:
                route, query = path, ""
            response = self.request("GET", route, query)
            self.assertEqual(response.status, 200, path)
            text = response.body.decode()
            for secret in ("secret-raw-marker", "raw-report-secret", "secret-lease"):
                self.assertNotIn(secret, text, path)
            self.assertNotIn("results/", text, path)


class ApiIsolationAndOpenApiTests(unittest.TestCase):
    def test_fastapi_is_isolated_from_core_package(self):
        api_files = list((ROOT / "api").glob("*.py"))
        self.assertTrue(api_files)
        for path in (ROOT / "rb_service").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("import fastapi", text, path)
            self.assertNotIn("from fastapi", text, path)
            self.assertNotIn("import uvicorn", text, path)
        requirements = (ROOT / "api" / "requirements.txt").read_text(encoding="utf-8")
        for line in ("fastapi==", "uvicorn==", "PyMySQL=="):
            self.assertIn(line, requirements)
        self.assertRegex(requirements, r"fastapi==\d+\.\d+\.\d+")
        # Importing core + API service must not load third-party packages.
        code = (
            "import sys; import rb_service.catalog_projection, rb_service.sqlcompat, api.service; "
            "assert 'fastapi' not in sys.modules and 'uvicorn' not in sys.modules "
            "and 'pymysql' not in sys.modules"
        )
        subprocess.run([sys.executable, "-c", code], cwd=ROOT, check=True)

    def test_openapi_routes_and_loopback_binding(self):
        app_text = (ROOT / "api" / "app.py").read_text(encoding="utf-8")
        for route in (
            "/healthz",
            "/livez",
            "/readyz",
            "/v1/manifest.json",
            "/v1/index.json",
            "/v1/search",
            "/v1/pipeline.json",
            "/v1/repos/{host}/{owner}/{name}/latest.json",
            "/v1/repos/{host}/{owner}/{name}/commits/{sha}",
            "/v1/repos/{host}/{owner}/{name}/history/index.json",
        ):
            self.assertIn(f'"{route}"', app_text)
        self.assertIn('openapi_url="/openapi.json"', app_text)
        self.assertNotIn("/raw", app_text)
        self.assertNotIn("/pilot", app_text)
        self.assertIn('"/{path:path}"', app_text)
        self.assertIn("include_in_schema=False", app_text)
        main = (ROOT / "api" / "__main__.py").read_text(encoding="utf-8")
        self.assertIn('host="127.0.0.1"', main)
        self.assertNotIn("0.0.0.0", main)

    def test_mysql_dsn_requires_tls_unless_explicit_test_opt_in(self):
        config = parse_mysql_dsn("mysql://user:pass@db.example:3306/catalog?ssl=required")
        self.assertEqual(config["ssl_mode"], "required")
        self.assertEqual(config["database"], "catalog")
        from rb_service.sqlcompat import connect_mysql

        with self.assertRaises(DBError) as ctx:
            connect_mysql("mysql://user:pass@db.example:3306/catalog?ssl=disabled")
        self.assertIn("TLS is required", str(ctx.exception))
        with self.assertRaises(DBError):
            parse_mysql_dsn("postgres://user:pass@host/db")


@unittest.skipUnless(
    os.environ.get("ORACLE_TEST_MYSQL_DSN"),
    "set ORACLE_TEST_MYSQL_DSN to a disposable MySQL database to run integration tests",
)
class DisposableMySQLIntegrationTests(unittest.TestCase):
    def test_projection_and_api_against_disposable_mysql(self):
        from rb_service.sqlcompat import connect_mysql

        dsn = os.environ["ORACLE_TEST_MYSQL_DSN"]
        allow_insecure = os.environ.get("ORACLE_TEST_MYSQL_ALLOW_INSECURE") == "1"
        try:
            conn = connect_mysql(dsn, allow_insecure=allow_insecure)
        except DBError as exc:
            self.skipTest(str(exc))
        try:
            for table in (
                "catalog_imports",
                "catalog_pipeline",
                "catalog_withdrawals",
                "catalog_assessments",
                "catalog_revisions",
                "catalog_repositories",
                "catalog_generations",
                "catalog_state",
                "schema_migrations",
            ):
                conn.execute(f"DROP TABLE IF EXISTS {table}")
            conn.commit()
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                fixture = ApiFixture(root)
                try:
                    fixture.add(REPO, A, raw_doc(REPO, A), expiry=FUTURE)
                    fixture.add(PENDING, A, raw_doc(PENDING, A), expiry=FUTURE)
                    fixture.pub.observe(PENDING, B)
                    fixture.pipeline()
                finally:
                    fixture.close()
                result = cp.project(fixture.publisher_db, fixture.site, conn, now=NOW)
                self.assertEqual(result["counts"]["repositories"], 2)
                response = service.handle(
                    conn,
                    "GET",
                    f"/v1/repos/huggingface.co/{REPO}/latest.json",
                    now=NOW,
                )
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.body)["status"], "verified_current")
                search = service.handle(conn, "GET", "/v1/search", "q=owner/&limit=1", now=NOW)
                self.assertEqual(search.status, 200)
                self.assertTrue(json.loads(search.body)["has_more"])
                manifest = service.handle(conn, "GET", "/v1/manifest.json", now=NOW)
                self.assertEqual(manifest.status, 200)
                self.assertEqual(json.loads(manifest.body)["counts"]["repos"], 2)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
