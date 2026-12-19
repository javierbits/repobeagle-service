"""Offline checks for continuous scanning, immutable history and publication."""

import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rb_service import archive, hub
from rb_service.db import State
from rb_service.isolation import isolated
from rb_service.migrate import migrate
from rb_service.poller import poll_once, process_queue
from rb_service.promote import promote_current
from rb_service.publish import Publisher
from rb_service.scheduler import reconcile
from rb_service.sources import source, target
from rb_service.worker import OUTCOMES, ScanError, validate

A = "a" * 40
B = "b" * 40
REPO = "owner/model"
TS = "2026-12-01T10:00:00Z"


def report(code):
    subject = "git-sha1:" + A
    d = {
        "schema": "decision",
        "schema_version": 1,
        "risk": "GREEN",
        "action": "load",
        "enforcement": "enforced",
        "subject_digest": subject,
        "outcome": OUTCOMES[code],
        "missing_checks": ["digest"] if code == 3 else [],
    }
    meta = {
        "commit": A,
        "ref": A,
        "target": target(REPO),
        "artifact_digest": subject,
        "scanned_at": TS,
        "complete": True,
        "pii_redacted": True,
        "tools": {"agent": {"ok": True}},
        "safety": {
            "identity": {
                "subject_digest": subject,
                "commit": A,
                "target": target(REPO),
            },
            "request": {"action": "load", "report_mode": "consumer"},
            "enforcement": "enforced",
            "decisions": {"load": d},
        },
    }
    return {
        "schema": "report",
        "schema_version": 2,
        "verdict": "GREEN",
        "risk": "GREEN",
        "action": "load",
        "decision": d,
        "meta": meta,
    }


class Migration(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.db = State(self.root / "state.db")
        self.addCleanup(self.db.close)
        self.out = self.root / "stage"
        self.pub = Publisher(self.root / "publication.db", self.out)
        self.addCleanup(self.pub.db.close)

    def test_contract(self):
        for code in range(4):
            self.assertEqual(
                validate(report(code), REPO, A, code, "load")["outcome"], OUTCOMES[code]
            )
        for key, value in (
            ("schema_version", 99),
            ("action", "execute"),
            ("risk", "RED"),
            ("decision", {}),
        ):
            doc = report(3)
            doc[key] = value
            with self.assertRaises(ScanError):
                validate(doc, REPO, A, 3, "load")
        for repo, sha, code in ((REPO, B, 3), ("another/model", A, 3), (REPO, A, 0)):
            with self.assertRaises(ScanError):
                validate(report(3), repo, sha, code, "load")

    def scan(self, code):
        path = self.root / "fixture.py"
        path.write_text(
            "import sys\nopen(sys.argv[sys.argv.index('--json')+1],'w').write("
            + repr(json.dumps(report(code)))
            + ")\nsys.exit("
            + str(code)
            + ")"
        )
        self.db.upsert_repo(REPO, A, None)
        self.db.enqueue(REPO, A)
        with patch(
            "rb_service.poller.repobeagle_command",
            return_value=[sys.executable, str(path)],
        ):
            return process_queue(
                self.db,
                out_dir=str(self.root),
                extra_args=["--consumer", "--action", "load"],
                log=lambda _: None,
            )

    def test_exit_three_and_immutable_rescan(self):
        self.assertEqual(self.scan(3)["failed"], 0)
        self.assertEqual(self.db.queue_size(), 0)
        self.assertEqual(self.db.latest_scan(REPO)["outcome"], "INSUFFICIENT")
        self.scan(1)
        rows = self.db.history(REPO)
        self.assertEqual(len(rows), 2)
        self.assertNotEqual(rows[0]["report_path"], rows[1]["report_path"])
        self.assertTrue(all((self.root / r["report_path"]).exists() for r in rows))

    def test_leases_and_dead_letters(self):
        self.db.enqueue(REPO, A)
        old = self.db.claim(1, now="2020-01-01T00:00:00Z")[0]
        other = State(self.db.path)
        self.addCleanup(other.close)
        job = other.claim(1)[0]
        self.assertFalse(self.db.claim(1))
        with self.assertRaises(RuntimeError), self.db.conn:
            self.db.finish(REPO, A, old["lease"])
        other.retry(job, 1, "timeout")
        self.assertEqual(self.db.stats()["failed"], 1)
        self.assertFalse(self.db.claim(1))
        different = State(self.db.path, "new-spec")
        self.addCleanup(different.close)
        self.assertTrue(different.enqueue(REPO, A))

    def test_capped_poll_crash_equal_timestamp_and_new_head(self):
        def item(name, sha, ts):
            return {"id": name, "sha": sha, "lastModified": ts}

        cursor = "https://huggingface.co/api/models?cursor="
        pages = {
            None: ([item(REPO, A, TS)], cursor + "2"),
            cursor + "2": ([item("other/model", A, TS)], cursor + "3"),
            cursor + "3": ([item("last/model", A, "2026-12-01T09:00:00Z")], None),
        }
        with patch.object(hub, "list_models_page", side_effect=lambda url, **kw: pages[url]):
            poll_once(self.db, max_pages=2, log=lambda _: None)
            self.assertIsNone(self.db.get_meta("last_modified_watermark"))
            pages[None] = ([item(REPO, B, "2026-12-01T11:00:00Z")], cursor + "2")
            resumed = State(self.db.path)
            self.addCleanup(resumed.close)
            s = poll_once(resumed, log=lambda _: None)
            self.assertEqual(s["queued"], 1)
            self.assertEqual(resumed.get_meta("last_modified_watermark"), TS)
            self.assertEqual(
                poll_once(resumed, overlap_minutes=0, max_pages=4, log=lambda _: None)["queued"],
                1,
            )
            self.assertEqual(resumed.queue_size(), 4)

    def test_expired_cursor(self):
        self.db.set_meta("hub_cursor", json.dumps({"next": "stale"}))
        self.db.set_meta("last_modified_watermark", TS)
        with (
            patch.object(hub, "list_models_page", side_effect=hub.HubError("HTTP 410")),
            self.assertRaises(hub.HubError),
        ):
            poll_once(self.db)
        self.assertEqual(self.db.get_meta("last_modified_watermark"), TS)
        self.assertNotIn("next", json.loads(self.db.get_meta("hub_cursor")))
        with self.assertRaises(hub.HubError):
            hub.list_models_page("https://invalid.example/api/models", token="fixture")

    def test_providers_and_freshness(self):
        names = [
            REPO,
            "owner@github.com/model",
            "owner@modelscope.cn/model",
            "owner@modelscope.ai/model",
        ]
        for name in names:
            self.assertEqual(source(target(name)), name)
        self.assertEqual(reconcile(self.db, names, lookup=lambda _: A, delay=0)["queued"], 4)
        self.assertEqual(reconcile(self.db, names, lookup=lambda _: A, delay=0)["queued"], 0)
        self.pub.sync(self.db)
        self.assertEqual(self.pub.render(), 4)
        self.assertEqual(self.pub.render(), 0)
        self.pub.observe(REPO, B)
        self.assertEqual(self.pub.render(), 1)
        self.assertIn("pending", (self.out / "repo/huggingface.co/owner/model.html").read_text())

    def test_import_idempotence_and_missing_bundle(self):
        raw = report(3)
        raw["meta"].update(scanned_sha=A, scanned_repo=REPO, index={"mode": "huggingface"})
        folder = self.root / "snapshot"
        rel = f"results/{REPO}@{A}.json"
        file = folder / rel
        file.parent.mkdir(parents=True)
        file.write_text(json.dumps(raw))
        root = self.root / "trust"
        root.write_bytes(b"fixture")
        vault = self.root / "vault"
        with patch.object(archive, "verify") as verify:
            self.assertEqual(archive.ingest(folder, vault, root)["quarantined"], 1)
            file.with_suffix(".sigstore.json").write_bytes(b"fixture")
            good = archive.ingest(folder, vault, root)
            self.assertEqual(good, archive.ingest(folder, vault, root))
            self.assertEqual(verify.call_count, 1)
            self.pub.restore(vault, good["manifest"])
            self.assertEqual(self.pub.render(), 1)
            self.pub.restore(vault, good["manifest"])
            self.assertEqual(self.pub.render(), 0)
            self.assertEqual((self.out / rel).read_bytes(), file.read_bytes())
            self.assertFalse((self.out / "repo/owner/model.html").exists())
            self.assertIn(
                "/repo/owner/model.html /repo/huggingface.co/owner/model 301",
                (self.out / "_redirects").read_text(),
            )
            with self.assertRaises(ValueError):
                archive.store(self.out / rel, b"overwrite")
            file.write_text("{}")
            self.assertEqual(archive.ingest(folder, vault, root)["quarantined"], 1)

    def test_legacy_migration(self):
        path = self.root / "old.sqlite"
        c = sqlite3.connect(path)
        c.executescript("""CREATE TABLE repos(repo,last_seen_sha,last_modified,first_seen,updated_at);
          CREATE TABLE scans(id,repo,sha,scanned_at,ruleset,ruleset_version,scanner_version,profile,verdict,counts_json,complete,tools_ok,report_path,scanned_sha);
          CREATE TABLE queue(repo,sha,enqueued_at,attempts,available_at);""")
        c.execute("INSERT INTO queue VALUES(?,?,?,0,NULL)", (REPO, A, TS))
        c.commit()
        c.close()
        self.assertEqual(migrate(path)["queue"], 1)
        backup = migrate(path, True)["backup"]
        self.assertTrue(Path(backup).exists())
        self.assertTrue(migrate(path, True)["current"])
        db = State(path)
        self.addCleanup(db.close)
        self.assertEqual(db.claim(1)[0]["repo"], REPO)

    def test_isolated_worker_configuration(self):
        spec = {
            "image": "scanner@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://egress:3128",
            "args": ["--consumer", "--action", "load"],
            "profile": "balanced",
            "platform": "linux/arm64",
        }
        with (
            patch(
                "subprocess.run",
                side_effect=[
                    subprocess.CompletedProcess([], 0, b"linux/arm64"),
                    subprocess.CompletedProcess([], 0, b"true isolated"),
                ],
            ) as run,
            patch(
                "rb_service.isolation.bounded_run",
                return_value=(3, b"{}"),
            ) as bounded,
        ):
            isolated(REPO, A, spec, 60)
            cmd = bounded.call_args.args[0]
            self.assertIn("--read-only", cmd)
            self.assertNotIn("-v", cmd)
            self.assertIn("--pull=never", cmd)
            self.assertIn("--label", cmd)
            self.assertTrue(any("repobeagle.job=" in x for x in cmd))
            self.assertIn("--ulimit", cmd)
            self.assertEqual(run.call_count, 2)
            with self.assertRaises(ValueError):
                isolated(REPO, A, dict(spec, network="host"), 60)
            with self.assertRaises(ValueError):
                isolated(REPO, A, dict(spec, image="latest"), 60)
            with patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, b"linux/amd64"),
            ):
                with self.assertRaisesRegex(ValueError, "platform"):
                    isolated(REPO, A, spec, 60)

    @unittest.skipUnless(shutil.which("cosign"), "requires local cosign")
    def test_auto_promote_current_scan(self):
        self.assertEqual(self.scan(0)["failed"], 0)
        self.pub.sync(self.db)
        with patch.dict(os.environ, COSIGN_PASSWORD=""):
            subprocess.run(["cosign", "generate-key-pair"], cwd=self.root, check=True)
            key = self.root / "cosign.key"
            pub = self.root / "cosign.pub"
            key.chmod(0o600)
            result = promote_current(
                self.db,
                self.pub,
                self.root,
                key,
                pub,
                expiry_days=30,
                now=1800000000.0,
            )
        self.assertEqual(result["promoted"], 1)
        self.assertEqual(result["failed_count"], 0)
        self.pub.render()
        page = self.out / "repo/huggingface.co/owner/model.html"
        self.assertIn(
            'Current assessment <span class="risk-pill GREEN">GREEN</span>', page.read_text()
        )
        with patch.dict(os.environ, COSIGN_PASSWORD=""):
            again = promote_current(
                self.db,
                self.pub,
                self.root,
                key,
                pub,
                expiry_days=30,
                now=1800000000.0,
            )
        self.assertEqual(again["promoted"], 0)

    @unittest.skipUnless(shutil.which("cosign"), "requires local cosign")
    def test_approved_signature_and_changed_head(self):
        self.scan(3)
        self.pub.sync(self.db)
        row = self.db.latest_scan(REPO)
        with patch.dict(os.environ, COSIGN_PASSWORD=""):
            subprocess.run(["cosign", "generate-key-pair"], cwd=self.root, check=True)
            args = (
                self.db,
                row["id"],
                row["report_digest"],
                self.root,
                self.root / "cosign.key",
                self.root / "cosign.pub",
            )
            self.pub.approve(*args)
            self.pub.render()
            page = self.out / "repo/huggingface.co/owner/model.html"
            self.assertIn(
                'Current assessment <span class="risk-pill GREEN">GREEN</span> <span class="status-pill verified_current">verified_current</span> · load · INSUFFICIENT',
                page.read_text(),
            )
            with self.assertRaisesRegex(ValueError, "already published"):
                self.pub.approve(*args)
            self.scan(2)
            self.assertEqual(self.pub.sync(self.db), 1)
            self.pub.render()
            self.assertIn("pending", page.read_text())
            self.pub.observe(REPO, B)
            with self.assertRaises(ValueError):
                self.pub.approve(*args)
            self.pub.render()
            self.assertNotIn("Current assessment", page.read_text())

    def test_change_stream_is_bounded_and_resumable(self):
        with self.db.conn:
            self.db.conn.executemany(
                "INSERT INTO repos(repo,last_seen_sha) VALUES(?,?)",
                [(f"sample/r{x}", A) for x in range(500)],
            )
        self.assertEqual(self.pub.sync(self.db), 500)
        self.assertEqual(self.pub.sync(self.db), 0)
        self.db.upsert_repo("sample/r20", A, None)
        self.assertEqual(self.pub.sync(self.db), 0)
        self.db.upsert_repo("sample/r20", B, None)
        self.db.set_meta("unavailable:sample/r20", TS)
        with (
            patch.object(self.pub, "observe", side_effect=RuntimeError("crash")),
            self.assertRaises(RuntimeError),
        ):
            self.pub.sync(self.db)
        self.assertEqual(self.pub.sync(self.db), 1)
        self.assertEqual(self.pub.sync(self.db), 0)
        self.db.set_meta("unavailable:sample/r20", "")
        self.assertEqual(self.pub.sync(self.db), 1)
        self.assertEqual(self.db.conn.execute("select count(*) from changes").fetchone()[0], 500)
        row = self.pub.db.execute("SELECT * FROM catalog WHERE repo='sample/r20'").fetchone()
        self.assertEqual(row["head"], B)
        self.assertFalse(row["unavailable"])

    def test_cli_passes_spec_and_surfaces_gaps(self):
        from rb_service.cli import main
        from rb_service.scheduler import spec_id

        spec = {
            "image": "scan@sha256:" + "a" * 64,
            "toolchain": "v1",
            "policy": "builtin",
            "selection": "repository",
            "network": "rb-restricted-test",
            "proxy": "http://egress:3128",
            "platform": "linux/arm64",
            "profile": "balanced",
            "ruleset": "v1",
            "args": ["--consumer", "--action", "load"],
        }
        path = self.root / "spec.json"
        path.write_text(json.dumps(spec))
        self.db.spec = spec_id(path)
        self.db.upsert_repo(REPO, A, None)
        self.db.enqueue(REPO, A)
        doc = report(3)
        doc["version"] = "v1"
        doc["meta"].update(profile="balanced", ruleset="v1", tools={"osv": {"ok": False}})
        with (
            patch(
                "rb_service.isolation.isolated", return_value=(3, json.dumps(doc).encode())
            ) as run,
            patch(
                "rb_service.isolation.relay_for",
                lambda spec: contextlib.nullcontext(),
            ),
        ):
            self.assertEqual(
                main(
                    [
                        "--spec",
                        str(path),
                        "--db",
                        str(self.db.path),
                        "scan",
                        "--out",
                        str(self.root),
                    ]
                ),
                0,
            )
            self.assertEqual(run.call_args.args[2], spec)
        self.assertFalse(self.db.latest_scan(REPO)["complete"])

    def test_network_name_alone_does_not_authorize_egress(self):
        spec = {
            "image": "scan@sha256:" + "a" * 64,
            "network": "rb-restricted-test",
            "proxy": "http://egress:3128",
            "profile": "balanced",
            "args": ["--consumer", "--action", "open"],
        }
        with patch(
            "subprocess.run", return_value=subprocess.CompletedProcess([], 0, b"false")
        ) as run:
            with self.assertRaisesRegex(ValueError, "must be internal"):
                isolated(REPO, A, spec, 60)
            self.assertEqual(run.call_count, 2)
        with patch(
            "subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0, b"linux/arm64"),
                subprocess.CompletedProcess([], 0, b"true"),
            ],
        ) as run:
            with self.assertRaisesRegex(ValueError, "isolated gateway"):
                isolated(REPO, A, spec, 60)
            self.assertEqual(run.call_count, 2)
        with (
            patch(
                "subprocess.run",
                side_effect=[
                    subprocess.CompletedProcess([], 0, b"linux/arm64"),
                    subprocess.CompletedProcess([], 0, b"true isolated"),
                    subprocess.CompletedProcess([], 0),
                ],
            ) as run,
            patch(
                "rb_service.isolation.bounded_run",
                side_effect=subprocess.TimeoutExpired(["docker"], 2),
            ),
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                isolated(REPO, A, spec, 2)
            self.assertEqual(run.call_args.args[0][:2], ["docker", "kill"])

    def test_health_and_scoped_retry(self):
        from rb_service.cli import main
        from rb_service.health import measure

        self.assertIn("discovery_stale", measure(self.db.conn, "legacy", 30, TS)["reasons"])
        self.db.set_meta("last_poll:legacy", TS)
        self.assertTrue(measure(self.db.conn, "legacy", 30, TS)["ok"])
        self.db.enqueue(REPO, A)
        row = self.db.claim(1)[0]
        self.db.retry(row, 1, "ScanError")
        self.assertIn("failed_jobs", measure(self.db.conn, "legacy", 30, TS)["reasons"])
        self.assertEqual(main(["--db", str(self.db.path), "retry", REPO, B]), 1)
        self.assertEqual(main(["--db", str(self.db.path), "retry", REPO, A]), 0)
        self.assertEqual(self.db.claim(1)[0]["attempts"], 0)
