#!/usr/bin/env python3
"""Service tests: state, pinned worker verification, poller enqueue, history site."""

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rb_service import hub
from rb_service.db import State
from rb_service.poller import poll_once
from rb_service.site import build_site
from rb_service.worker import ScanError, run_scan

SHA1 = "1" * 40
SHA2 = "2" * 40

FAKE_CLI = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if not args or args[0] != "scan":
    sys.exit(3)
target = args[1]
ref = args[args.index("--ref") + 1]
out = args[args.index("--json") + 1]
commit = os.environ.get("FAKE_WRONG_COMMIT") or ref
report = {
    "version": "9.9.9",
    "verdict": os.environ.get("FAKE_VERDICT", "YELLOW"),
    "why": "test",
    "counts": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
    "meta": {
        "target": target,
        "ref": ref,
        "commit": commit,
        "scanned_at": "2026-12-16T00:00:00Z",
        "ruleset": "abc123",
        "ruleset_version": "1.0.0",
        "profile": "balanced",
        "complete": True,
        "tools": {"gitleaks": {"ok": True}, "semgrep": {"ok": os.environ.get("FAKE_TOOL_OK", "1") == "1"}},
    },
    "findings": [],
    "notes": [],
}
open(out, "w").write(json.dumps(report))
sys.exit(0)
"""


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.db = State(self.tmp / "state.sqlite3")

    def tearDown(self):
        self.db.close()
        self.td.cleanup()

    def fake_cli(self):
        path = self.tmp / "fake_repobeagle.py"
        path.write_text(FAKE_CLI, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return [sys.executable, str(path)]

    def test_state_queue_and_history(self):
        self.assertTrue(self.db.enqueue("a/b", SHA1))
        self.assertFalse(self.db.enqueue("a/b", SHA1))
        rows = self.db.claim(10)
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.db.claim(10), [])
        meta = {
            "ruleset": "abc123",
            "ruleset_version": "1.0.0",
            "scanner_version": "9.9.9",
            "profile": "balanced",
            "scanned_sha": SHA1,
        }
        self.db.record_scan(
            repo="a/b",
            sha=SHA1,
            scanned_at="2026-12-16T00:00:00Z",
            meta=meta,
            verdict="GREEN",
            counts={"critical": 0, "high": 0, "medium": 0, "low": 0},
            complete=True,
            tools_ok=True,
            report_path="results/a/b/1/r.json",
        )
        self.db.finish("a/b", SHA1, rows[0]["lease"])
        self.assertTrue(self.db.has_scan("a/b", SHA1))
        self.assertEqual(self.db.queue_size(), 0)
        self.assertEqual(len(self.db.history("a/b")), 1)
        self.assertEqual(self.db.stats()["verdicts"], {"GREEN": 1})
        self.assertEqual(self.db.enqueue_stale_ruleset("2.0.0"), 1)
        self.assertEqual(self.db.enqueue_stale_ruleset("1.0.0"), 0)

    def test_worker_pins_commit_and_requires_tools(self):
        out = self.tmp / "public"
        res = run_scan(
            "a/b",
            SHA1,
            out_dir=out,
            command=self.fake_cli(),
            env=dict(os.environ, FAKE_TOOL_OK="1"),
        )
        self.assertEqual(res["verdict"], "YELLOW")
        self.assertTrue(res["complete"])
        self.assertTrue(res["tools_ok"])
        saved = json.loads((out / res["report_path"]).read_text(encoding="utf-8"))
        self.assertEqual(saved["meta"]["commit"], SHA1)
        self.assertTrue(res["report_path"].startswith(f"results/a/b/{SHA1}/"))

        gap = run_scan(
            "a/b",
            SHA2,
            out_dir=out,
            command=self.fake_cli(),
            env=dict(os.environ, FAKE_TOOL_OK="0"),
        )
        self.assertFalse(gap["tools_ok"])
        self.assertFalse(gap["complete"])

        with self.assertRaises(ScanError):
            run_scan(
                "a/b",
                SHA2,
                out_dir=out,
                command=self.fake_cli(),
                env=dict(os.environ, FAKE_WRONG_COMMIT="3" * 40),
            )

    def test_poller_enqueues_only_unscanned_shas(self):
        pages = [
            {
                "id": "a/b",
                "sha": SHA1,
                "lastModified": "2026-12-16T00:00:00.000Z",
            },
            {
                "id": "c/d",
                "sha": SHA2,
                "lastModified": "2026-12-15T23:00:00.000Z",
            },
        ]

        def fake_page(url=None, **kwargs):
            return (pages, None) if url is None else ([], None)

        with mock.patch.object(hub, "list_models_page", side_effect=fake_page):
            summary = poll_once(self.db, max_pages=1, log=lambda m: None)
        self.assertEqual(summary["queued"], 2)
        self.assertEqual(summary["seen"], 2)
        self.assertEqual(self.db.queue_size(), 2)

        # Same SHAs again: nothing new is queued.
        with mock.patch.object(hub, "list_models_page", side_effect=fake_page):
            summary2 = poll_once(
                self.db, max_pages=1, bootstrap=True, log=lambda m: None
            )
        self.assertEqual(summary2["queued"], 0)

        # A moved commit is queued again.
        pages[0]["sha"] = "4" * 40
        with mock.patch.object(hub, "list_models_page", side_effect=fake_page):
            summary3 = poll_once(
                self.db, max_pages=1, bootstrap=True, log=lambda m: None
            )
        self.assertEqual(summary3["queued"], 1)

    def test_site_shows_history_and_regressions(self):
        out = self.tmp / "public"
        meta = {
            "ruleset": "abc123",
            "ruleset_version": "1.0.0",
            "scanner_version": "9.9.9",
            "profile": "balanced",
        }
        for sha, verdict, ts, crit in (
            (SHA1, "GREEN", "2026-12-15T00:00:00Z", 0),
            (SHA2, "RED", "2026-12-16T00:00:00Z", 1),
        ):
            rel = f"results/a/b/{sha}/1.0.0.json"
            report = {
                "version": "9.9.9",
                "verdict": verdict,
                "counts": {"critical": crit, "high": 0, "medium": 0, "low": 0},
                "meta": dict(
                    meta, commit=sha, scanned_sha=sha, scanned_at=ts, complete=True
                ),
                "findings": [
                    {
                        "severity": "critical",
                        "rule": "test-rule",
                        "file": "model.py",
                        "line": 3,
                        "title": "test finding",
                    }
                ]
                if crit
                else [],
                "notes": [],
            }
            path = out / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(report), encoding="utf-8")
            self.db.record_scan(
                repo="a/b",
                sha=sha,
                scanned_at=ts,
                meta=dict(meta, scanned_sha=sha),
                verdict=verdict,
                counts=report["counts"],
                complete=True,
                tools_ok=True,
                report_path=rel,
            )
        built = build_site(self.db, out)
        self.assertEqual(built["repos"], 1)
        self.assertEqual(built["scans"], 2)
        hist = json.loads(
            (out / "history" / "a" / "b.json").read_text(encoding="utf-8")
        )
        self.assertEqual([s["sha"] for s in hist["scans"]], [SHA2, SHA1])
        self.assertEqual([s["verdict"] for s in hist["scans"]], ["RED", "GREEN"])
        self.assertTrue((out / "repo.html").is_file())
        self.assertTrue((out / "report" / "a" / "b" / SHA2 / "1.0.0.html").is_file())
        index = (out / "index.html").read_text(encoding="utf-8")
        self.assertIn("Recent verdict regressions", index)
        self.assertIn("GREEN → RED", index)
        self.assertIn("repo.html?repo=a/b", index)
        changes = json.loads((out / "changes.json").read_text(encoding="utf-8"))
        self.assertEqual(len(changes), 1)
        self.assertTrue(changes[0]["regression"])
        self.assertEqual(changes[0]["from"], "GREEN")
        self.assertEqual(changes[0]["to"], "RED")

    def test_hub_next_link(self):
        link = '<https://huggingface.co/api/models?cursor=abc>; rel="next"'
        self.assertEqual(
            hub.parse_next_link(link), "https://huggingface.co/api/models?cursor=abc"
        )
        self.assertIsNone(hub.parse_next_link(None))


if __name__ == "__main__":
    unittest.main()
