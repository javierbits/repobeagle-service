import contextlib
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rb_service import disclosure, release, shadow
from rb_service.db import State
from rb_service.origin import LocalOrigin
from rb_service.publish import Publisher
from rb_service.release import ReleaseError, publish_release
from rb_service.sources import legacy, target

REPO = "owner/model"
A = "a" * 40
B = "b" * 40
TS = "2026-12-17T10:00:00Z"
NOW = 1797501900.0


def report(
    repo=REPO,
    sha=A,
    *,
    risk="YELLOW",
    outcome="REVIEW",
    complete=True,
    tools=None,
    enforced=True,
    findings=None,
    version="9.9.9",
):
    decision = (
        {
            "schema": "decision",
            "schema_version": 1,
            "risk": risk,
            "action": "download",
            "enforcement": "enforced",
            "outcome": outcome,
            "missing_checks": [],
        }
        if enforced
        else {}
    )
    doc = {
        "schema": "report",
        "schema_version": 2,
        "version": version,
        "verdict": risk,
        "risk": risk,
        "findings": findings or [],
        "counts": {"medium": 1},
        "meta": {
            "target": target(repo),
            "commit": sha,
            "scanned_at": TS,
            "complete": complete,
            "ruleset": "r1",
            "ruleset_version": "1.0.0",
            "profile": "balanced",
            "pii_redacted": True,
            "tools": tools if tools is not None else {"agent": {"ok": True}},
        },
    }
    if enforced:
        doc.update(
            action="download",
            decision=decision,
            meta={**doc["meta"], "action": "download", "outcome": outcome},
        )
    return doc


def write_report(site: Path, rel: str, doc: dict, *, bundle=True):
    path = site / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(doc).encode())
    if bundle:
        bundle_path = site / (rel[:-5] + ".sigstore.json")
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle_path.write_bytes(b"bundle")


class ShadowTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.baseline = self.root / "baseline"
        self.candidate = self.root / "candidate"
        self.baseline.mkdir()
        self.candidate.mkdir()
        (self.baseline / "index.html").write_text(
            '<a href="results/owner/model@' + A + '.json">r</a>'
        )
        # Matched, comparable, advisory vs enforced only.
        write_report(self.baseline, f"results/owner/model@{A}.json", report(enforced=False))
        write_report(self.candidate, f"evidence/owner/model/{A}/base.json", report(enforced=True))
        # Outcome difference.
        write_report(
            self.baseline,
            f"results/owner/out@{B}.json",
            report(repo="owner/out", sha=B, risk="GREEN", outcome=None, enforced=False),
        )
        write_report(
            self.candidate,
            f"evidence/owner/out/{B}/out.json",
            report(repo="owner/out", sha=B, risk="RED", outcome="BLOCK"),
        )
        # Coverage delta only.
        write_report(
            self.baseline,
            f"results/owner/cov@{A}.json",
            report(repo="owner/cov", sha=A, tools={"agent": {"ok": True}}),
        )
        write_report(
            self.candidate,
            f"evidence/owner/cov/{A}/cov.json",
            report(repo="owner/cov", sha=A, tools={"agent": {"ok": True}, "osv": {"ok": False}}),
        )
        # Incomplete favorable authorization.
        write_report(
            self.baseline,
            f"results/owner/allow@{A}.json",
            report(repo="owner/allow", sha=A, risk="GREEN", outcome="ALLOW"),
        )
        write_report(
            self.candidate,
            f"evidence/owner/allow/{A}/allow.json",
            report(repo="owner/allow", sha=A, risk="GREEN", outcome="ALLOW", complete=False),
        )
        # Unresolved disclosure (seeded secret).
        secret = "token ghp_" + "a" * 24
        write_report(
            self.baseline, f"results/owner/secret@{A}.json", report(repo="owner/secret", sha=A)
        )
        write_report(
            self.candidate,
            f"evidence/owner/secret/{A}/secret.json",
            report(
                repo="owner/secret",
                sha=A,
                findings=[{"rule": "r", "severity": "high", "message": secret}],
            ),
        )
        # Missing signature.
        write_report(
            self.baseline,
            f"results/owner/sig@{A}.json",
            report(repo="owner/sig", sha=A),
            bundle=True,
        )
        write_report(
            self.candidate,
            f"evidence/owner/sig/{A}/sig.json",
            report(repo="owner/sig", sha=A),
            bundle=False,
        )
        # Missing in candidate.
        write_report(
            self.baseline, f"results/owner/missing@{A}.json", report(repo="owner/missing", sha=A)
        )
        # Extra in candidate.
        write_report(
            self.candidate,
            f"evidence/owner/extra/{A}/extra.json",
            report(repo="owner/extra", sha=A),
        )
        # Unmatched revisions for one repo.
        write_report(
            self.baseline, f"results/owner/moved@{A}.json", report(repo="owner/moved", sha=A)
        )
        write_report(
            self.candidate,
            f"evidence/owner/moved/{B}/moved.json",
            report(repo="owner/moved", sha=B),
        )
        # Broken link in candidate page.
        broken = self.candidate / "repo" / "broken.html"
        broken.parent.mkdir(parents=True, exist_ok=True)
        broken.write_text('<a href="/missing-file.json">broken</a>')

    def test_compare_discrepancies_resolutions_and_markdown(self):
        manifest = self._generated_manifest(self.candidate)
        result = shadow.compare_generations(
            self.baseline, self.candidate, generated_manifest=manifest
        )
        self.assertEqual(result["schema"], "shadow-reconciliation")
        self.assertGreater(result["summary"]["matched"], 5)
        self.assertEqual(
            result["summary"]["matched_provider_counts"],
            {"huggingface": result["summary"]["matched"]},
        )
        self.assertEqual(
            result["summary"]["matched_provider_counts_generated"],
            {"huggingface": result["summary"]["matched"]},
        )
        self.assertEqual(result["summary"]["matched_imported"], 0)
        self.assertEqual(result["summary"]["matched_unknown"], 0)
        self.assertGreater(result["summary"]["advisory_vs_enforced"], 0)
        self.assertGreater(result["summary"]["coverage_deltas"], 0)
        self.assertEqual(result["summary"]["incomplete_favorable"], 1)
        self.assertEqual(result["summary"]["unresolved_disclosures"], 1)
        self.assertEqual(result["summary"]["signature_failures"], 1)
        self.assertEqual(result["summary"]["broken_links"], 1)
        kinds = {d["kind"] for d in result["discrepancies"]}
        for kind in (
            "outcome_difference",
            "incomplete_favorable_authorization",
            "unresolved_disclosure",
            "missing_signature",
            "missing_in_candidate",
            "extra_in_candidate",
            "broken_link",
        ):
            self.assertIn(kind, kinds)
        for d in result["discrepancies"]:
            self.assertIn("owner", d)
            self.assertIn("resolution", d)
            self.assertEqual(d["status"], "open")
        self.assertTrue(
            any(u["repository"] == "owner/moved" for u in result["unmatched_revisions"])
        )
        # Resolve all discrepancies by id; open count drops to zero.
        resolutions = {
            d["id"]: {"owner": "operator", "resolution": "reviewed", "status": "resolved"}
            for d in result["discrepancies"]
        }
        resolved = shadow.compare_generations(
            self.baseline, self.candidate, resolutions=resolutions
        )
        self.assertEqual(resolved["summary"]["open_discrepancies"], 0)
        bad_id = result["discrepancies"][0]["id"]
        contradictory = {
            bad_id: {
                "id": "f" * 12,
                "owner": "operator",
                "resolution": "reviewed",
                "status": "resolved",
            }
        }
        with self.assertRaisesRegex(ValueError, "does not match"):
            shadow.compare_generations(self.baseline, self.candidate, resolutions=contradictory)
        resolutions_path = self.root / "bad-resolutions.json"
        resolutions_path.write_text(json.dumps(contradictory))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = shadow.main(
                [
                    "--baseline",
                    str(self.baseline),
                    "--candidate",
                    str(self.candidate),
                    "--resolutions",
                    str(resolutions_path),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("resolution", err.getvalue())
        null_resolutions = {
            d["id"]: {
                "owner": "operator",
                "resolution": "reviewed",
                "status": "resolved",
            }
            for d in result["discrepancies"]
        }
        next(iter(null_resolutions.values()))["id"] = None
        with self.assertRaisesRegex(ValueError, "invalid resolution id"):
            shadow.compare_generations(self.baseline, self.candidate, resolutions=null_resolutions)
        null_path = self.root / "null-resolutions.json"
        null_path.write_text(json.dumps(null_resolutions))
        null_err = io.StringIO()
        with contextlib.redirect_stderr(null_err):
            null_rc = shadow.main(
                [
                    "--baseline",
                    str(self.baseline),
                    "--candidate",
                    str(self.candidate),
                    "--resolutions",
                    str(null_path),
                ]
            )
        self.assertEqual(null_rc, 2)
        self.assertIn("resolution", null_err.getvalue())
        markdown = shadow.to_markdown(result)
        self.assertIn("# Shadow comparison", markdown)
        self.assertIn("Color/outcome totals are not proof of equivalence", markdown)
        self.assertIn("unassigned", markdown)

    def test_go_no_go_gates(self):
        result = shadow.compare_generations(self.baseline, self.candidate)
        gates = shadow.go_no_go(result)
        self.assertFalse(gates["ready"])
        self.assertIn("zero_unexplained_differences", gates["blockers"])
        self.assertIn("historical_accounted", gates["blockers"])
        # Even with discrepancies resolved, incomplete favorable/disclosure counts
        # are summary facts, so build a clean report for the pass path.
        clean = {
            "summary": {
                "baseline_reports": 3,
                "candidate_reports": 3,
                "matched": 3,
                "matched_provider_counts": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_generated": 3,
                "matched_generated_in_refresh": 3,
                "matched_imported": 0,
                "matched_unknown": 0,
                "matched_provider_counts_generated": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_provider_counts_generated_in_refresh": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_provider_counts_imported": {},
                "matched_provider_counts_unknown": {},
                "candidate_generated": 3,
                "candidate_imported": 0,
                "candidate_unknown": 0,
                "candidate_unique": 3,
                "generated_manifest_attempts": 3,
                "post_refresh_reports": 3,
                "post_refresh_unique": 3,
                "post_refresh_parse_errors": 0,
                "discrepancies": 0,
                "parse_errors": 0,
                "broken_links": 0,
                "signature_failures": 0,
                "open_discrepancies": 0,
                "incomplete_favorable": 0,
                "unresolved_disclosures": 0,
                "expired_evidence": 0,
            },
            "freshness": {
                "evaluated_at": "2026-12-17T10:00:00Z",
                "earliest_expiry": None,
                "expiring_reports": 0,
            },
        }
        evidence = self._all_evidence()
        ready = shadow.go_no_go(clean, evidence)
        self.assertTrue(ready["ready"], ready["blockers"])
        self.assertEqual(ready["blockers"], [])
        partial_providers = {
            **clean,
            "summary": {
                **clean["summary"],
                "matched_provider_counts": {"github": 1, "huggingface": 1},
            },
        }
        blocked_providers = shadow.go_no_go(partial_providers, evidence)
        self.assertFalse(blocked_providers["ready"])
        self.assertIn("three_source_coverage", blocked_providers["blockers"])
        missing_counts = {
            **clean,
            "summary": {
                key: value
                for key, value in clean["summary"].items()
                if key != "matched_provider_counts"
            },
        }
        self.assertIn(
            "three_source_coverage",
            shadow.go_no_go(missing_counts, evidence)["blockers"],
        )
        for patch in (
            {"matched": 1, "baseline_reports": 3, "candidate_reports": 3},
            {"matched": 3, "baseline_reports": 2, "candidate_reports": 3},
            {"matched": 3, "baseline_reports": 3, "candidate_reports": 2},
            {
                "matched": 3,
                "baseline_reports": 3,
                "candidate_reports": 3,
                "matched_provider_counts": {"github": -1, "huggingface": 2, "modelscope": 2},
            },
        ):
            bad_summary = {**clean["summary"], **patch}
            blocked_bad = shadow.go_no_go({"summary": bad_summary}, evidence)
            self.assertFalse(blocked_bad["ready"])
            self.assertIn("three_source_coverage", blocked_bad["blockers"])
        for key in evidence:
            with self.subTest(key=key):
                missing = evidence.copy()
                del missing[key]
                self.assertFalse(shadow.go_no_go(clean, missing)["ready"])
                self.assertFalse(shadow.go_no_go(clean, {**evidence, key: "true"})["ready"])
        partial = dict(evidence, verifier_released=False)
        blocked = shadow.go_no_go(clean, partial)
        self.assertFalse(blocked["ready"])
        self.assertIn("verifier_released", blocked["blockers"])
        # Unknown evidence is a blocker, not a pass.
        unknown = shadow.go_no_go(clean, {})
        self.assertFalse(unknown["ready"])
        self.assertTrue(
            all(
                item["passed"] is None
                for item in unknown["checklist"]
                if item["id"]
                not in (
                    "zero_unexplained_differences",
                    "three_source_coverage",
                    "refresh_coverage",
                    "freshness_at_evaluation",
                )
            )
        )
        self.assertTrue(all(entry[1].startswith("tests.") for entry in shadow.REHEARSAL_MATRIX))
        imported_only = {
            "summary": {
                **clean["summary"],
                "matched_generated": 0,
                "matched_generated_in_refresh": 0,
                "matched_imported": 3,
                "matched_unknown": 0,
                "matched_provider_counts_generated": {},
                "matched_provider_counts_generated_in_refresh": {},
                "matched_provider_counts_imported": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_provider_counts_unknown": {},
                "candidate_generated": 0,
                "candidate_imported": 3,
                "candidate_unknown": 0,
                "candidate_unique": 3,
                "generated_manifest_attempts": 3,
            }
        }
        blocked_imported = shadow.go_no_go(imported_only, evidence)
        self.assertFalse(blocked_imported["ready"])
        self.assertIn("refresh_coverage", blocked_imported["blockers"])
        # Missing summary/inputs cannot satisfy gates.
        blocked_empty = shadow.go_no_go({}, evidence)
        self.assertFalse(blocked_empty["ready"])
        self.assertIn("zero_unexplained_differences", blocked_empty["blockers"])
        self.assertIn("historical_accounted", blocked_empty["blockers"])
        # Missing site directories and malformed reports are surfaced.
        missing_dir = self.root / "missing-site"
        with self.assertRaisesRegex(ValueError, "missing site directory"):
            shadow.compare_generations(self.baseline, missing_dir)
        malformed = self.root / "malformed"
        (malformed / "results").mkdir(parents=True)
        (malformed / "results" / "bad.json").write_text("{not json")
        result = shadow.compare_generations(self.baseline, malformed)
        self.assertGreaterEqual(result["summary"]["parse_errors"], 1)
        self.assertIn("invalid_report", {d["kind"] for d in result["discrepancies"]})
        self.assertFalse(shadow.go_no_go(result, evidence)["ready"])

    def _full_evidence(self, report):
        evidence = shadow.evidence_template(now="2026-12-17T10:00:00Z")
        evidence["valid_until"] = "2026-12-18T00:00:00Z"
        manifest = report.get("generated_manifest")
        if isinstance(manifest, dict):
            evidence["generated_manifest_sha256"] = manifest["sha256"]
            evidence["rehearsal_window"] = manifest["rehearsal_window"]
        evidence["commits"] = {"service": "abc1234", "cli": "def5678"}
        evidence["spec"] = {
            "image": "img@sha256:" + "a" * 64,
            "ruleset": "r1",
            "toolchain": "v1",
            "profile": "balanced",
            "policy": "builtin",
        }
        evidence["trust_policy"] = {
            "authority": "service",
            "issuer": "issuer",
            "verifier": "cosign",
            "transparency_log": "required",
        }
        for side in ("baseline", "post_refresh", "candidate"):
            container = report.get(side)
            generation = container.get("generation") if isinstance(container, dict) else None
            evidence["generations"][side] = {
                "id": f"{side}-1",
                "manifest_sha256": generation["sha256"],
            }
        for name in evidence["drills"]:
            evidence["drills"][name] = {
                "passed": True,
                "evidence": f"tests:{name}",
                "owner": "operator",
                "at": "2026-12-17T10:00:00Z",
            }
        evidence["approvals"] = {
            "approved_by": "operator",
            "change_window": "2026-12-18T01:00:00Z/02:00:00Z",
            "recorded_at": "2026-12-17T10:00:00Z",
        }
        for key in shadow.EVIDENCE_GATE_KEYS:
            evidence[key] = True
        return evidence

    def test_evidence_template_bindings_staleness_and_cli(self):
        from ops import go_no_go as go_no_go_cli
        from ops import rehearse

        for side, rel in (
            ("baseline", "manifest.json"),
            ("post_refresh", "v1/manifest.json"),
            ("candidate", "v1/manifest.json"),
        ):
            site = self.root / f"binding-{side}"
            site.mkdir()
            (site / rel).parent.mkdir(parents=True, exist_ok=True)
            (site / rel).write_bytes(
                json.dumps({"schema": "catalog-manifest", "generation": 7}).encode()
            )
        report = {
            "baseline": {
                "generation": {
                    "sha256": hashlib.sha256(
                        (self.root / "binding-baseline" / "manifest.json").read_bytes()
                    ).hexdigest()
                }
            },
            "post_refresh": {
                "reports": 3,
                "unique": 3,
                "parse_errors": 0,
                "generation": {
                    "sha256": hashlib.sha256(
                        (self.root / "binding-post_refresh" / "v1/manifest.json").read_bytes()
                    ).hexdigest()
                },
            },
            "candidate": {
                "generation": {
                    "sha256": hashlib.sha256(
                        (self.root / "binding-candidate" / "v1/manifest.json").read_bytes()
                    ).hexdigest()
                }
            },
            "generated_manifest": {
                "sha256": "c" * 64,
                "attempts": 3,
                "rehearsal_window": {
                    "start": "2026-12-17T09:00:00Z",
                    "end": "2026-12-17T11:00:00Z",
                },
            },
            "freshness": {
                "evaluated_at": "2026-12-17T10:00:00Z",
                "earliest_expiry": None,
                "expiring_reports": 0,
            },
            "discrepancies": [],
            "summary": {
                "baseline_reports": 3,
                "candidate_reports": 3,
                "matched": 3,
                "matched_provider_counts": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_generated": 3,
                "matched_generated_in_refresh": 3,
                "matched_imported": 0,
                "matched_unknown": 0,
                "matched_provider_counts_generated": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_provider_counts_generated_in_refresh": {
                    "github": 1,
                    "huggingface": 1,
                    "modelscope": 1,
                },
                "matched_provider_counts_imported": {},
                "matched_provider_counts_unknown": {},
                "candidate_generated": 3,
                "candidate_imported": 0,
                "candidate_unknown": 0,
                "candidate_unique": 3,
                "generated_manifest_attempts": 3,
                "post_refresh_reports": 3,
                "post_refresh_unique": 3,
                "post_refresh_parse_errors": 0,
                "discrepancies": 0,
                "parse_errors": 0,
                "broken_links": 0,
                "signature_failures": 0,
                "open_discrepancies": 0,
                "incomplete_favorable": 0,
                "unresolved_disclosures": 0,
                "expired_evidence": 0,
            },
        }
        evidence = self._full_evidence(report)
        self.assertEqual(set(shadow.evidence_template()), set(evidence))
        ready = shadow.evaluate_release_gates(report, evidence, now="2026-12-17T12:00:00Z")
        self.assertTrue(ready["ready"], ready["validation"])
        self.assertTrue(ready["validation"]["ok"])

        stale = dict(evidence, valid_until="2026-12-17T11:00:00Z")
        self.assertFalse(
            shadow.evaluate_release_gates(report, stale, now="2026-12-17T12:00:00Z")["ready"]
        )
        wrong = json.loads(json.dumps(evidence))
        wrong["generations"]["candidate"]["manifest_sha256"] = "0" * 64
        bad = shadow.evaluate_release_gates(report, wrong, now="2026-12-17T12:00:00Z")
        self.assertFalse(bad["ready"])
        self.assertIn("evidence_invalid", bad["blockers"])
        missing_drill = json.loads(json.dumps(evidence))
        del missing_drill["drills"]["backup_recovery"]
        self.assertFalse(
            shadow.evaluate_release_gates(report, missing_drill, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        string_gate = dict(evidence, approval_recorded="true")
        self.assertFalse(
            shadow.evaluate_release_gates(report, string_gate, now="2026-12-17T12:00:00Z")["ready"]
        )
        no_owner = json.loads(json.dumps(evidence))
        no_owner["drills"]["backup_recovery"].pop("owner")
        self.assertFalse(
            shadow.evaluate_release_gates(report, no_owner, now="2026-12-17T12:00:00Z")["ready"]
        )
        no_at = json.loads(json.dumps(evidence))
        no_at["drills"]["backup_recovery"].pop("at")
        self.assertFalse(
            shadow.evaluate_release_gates(report, no_at, now="2026-12-17T12:00:00Z")["ready"]
        )
        no_resolutions = json.loads(json.dumps(evidence))
        del no_resolutions["resolutions"]
        self.assertFalse(
            shadow.evaluate_release_gates(report, no_resolutions, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        unknown_resolution = json.loads(json.dumps(evidence))
        unknown_resolution["resolutions"] = [
            {
                "id": "not-a-discrepancy",
                "owner": "operator",
                "resolution": "reviewed",
                "status": "resolved",
            }
        ]
        self.assertFalse(
            shadow.evaluate_release_gates(report, unknown_resolution, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        bad_generated_at = dict(evidence, generated_at="not-a-timestamp")
        self.assertFalse(
            shadow.evaluate_release_gates(report, bad_generated_at, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        inconsistent = json.loads(json.dumps(report))
        inconsistent["summary"]["matched_provider_counts_generated"] = {
            "github": 2,
            "huggingface": 1,
            "modelscope": 1,
        }
        inconsistent_result = shadow.evaluate_release_gates(
            inconsistent, evidence, now="2026-12-17T12:00:00Z"
        )
        self.assertFalse(inconsistent_result["ready"])
        self.assertIn("refresh_coverage", inconsistent_result["blockers"])
        empty_post = json.loads(json.dumps(report))
        empty_post["post_refresh"]["reports"] = 0
        self.assertFalse(
            shadow.evaluate_release_gates(empty_post, evidence, now="2026-12-17T12:00:00Z")["ready"]
        )
        zero_attempts = json.loads(json.dumps(report))
        zero_attempts["generated_manifest"]["attempts"] = 0
        self.assertFalse(
            shadow.evaluate_release_gates(zero_attempts, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        wrong_post_count = json.loads(json.dumps(report))
        wrong_post_count["summary"]["post_refresh_reports"] = 1
        self.assertFalse(
            shadow.evaluate_release_gates(wrong_post_count, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        null_discrepancies = json.loads(json.dumps(report))
        null_discrepancies["discrepancies"] = None
        null_discrepancies["summary"]["discrepancies"] = 1
        self.assertFalse(
            shadow.evaluate_release_gates(null_discrepancies, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        too_many_expiring = json.loads(json.dumps(report))
        too_many_expiring["freshness"]["earliest_expiry"] = "2026-12-17T11:00:00Z"
        too_many_expiring["freshness"]["expiring_reports"] = 4
        self.assertFalse(
            shadow.evaluate_release_gates(too_many_expiring, evidence, now="2026-12-17T10:30:00Z")[
                "ready"
            ]
        )
        inflated_candidate = json.loads(json.dumps(report))
        inflated_candidate["summary"]["candidate_generated"] = 999
        inflated_result = shadow.evaluate_release_gates(
            inflated_candidate, evidence, now="2026-12-17T12:00:00Z"
        )
        self.assertFalse(inflated_result["ready"])
        self.assertIn("refresh_coverage", inflated_result["blockers"])
        low_unique = json.loads(json.dumps(report))
        low_unique["post_refresh"]["unique"] = 1
        low_unique["summary"]["post_refresh_unique"] = 1
        low_unique_result = shadow.evaluate_release_gates(
            low_unique, evidence, now="2026-12-17T12:00:00Z"
        )
        self.assertFalse(low_unique_result["ready"])
        self.assertIn("refresh_coverage", low_unique_result["blockers"])
        float_unique = json.loads(json.dumps(report))
        float_unique["post_refresh"]["unique"] = 3.0
        self.assertFalse(
            shadow.evaluate_release_gates(float_unique, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        missing_unique = json.loads(json.dumps(report))
        missing_unique["post_refresh"].pop("unique")
        self.assertFalse(
            shadow.evaluate_release_gates(missing_unique, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        false_parse = json.loads(json.dumps(report))
        false_parse["post_refresh"]["parse_errors"] = False
        self.assertFalse(
            shadow.evaluate_release_gates(false_parse, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        string_candidate = json.loads(json.dumps(report))
        string_candidate["summary"]["candidate_reports"] = "3"
        string_candidate_result = shadow.evaluate_release_gates(
            string_candidate, evidence, now="2026-12-17T12:00:00Z"
        )
        self.assertFalse(string_candidate_result["ready"])
        bad_list_id = json.loads(json.dumps(report))
        bad_list_id["discrepancies"] = [
            {
                "id": [],
                "status": "resolved",
                "owner": "operator",
                "resolution": "reviewed",
            }
        ]
        bad_list_id["summary"]["discrepancies"] = 1
        bad_list_id["summary"]["open_discrepancies"] = 0
        self.assertFalse(
            shadow.evaluate_release_gates(bad_list_id, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        contradictory_mapping = json.loads(json.dumps(report))
        contradictory_mapping["discrepancies"] = [
            {
                "id": "0123456789ab",
                "status": "resolved",
                "owner": "operator",
                "resolution": "reviewed",
            }
        ]
        contradictory_mapping["summary"]["discrepancies"] = 1
        contradictory_mapping["summary"]["open_discrepancies"] = 0
        contradictory_evidence = json.loads(json.dumps(evidence))
        contradictory_evidence["resolutions"] = {
            "0123456789ab": {
                "id": "ffffffffffff",
                "status": "resolved",
                "owner": "operator",
                "resolution": "reviewed",
            }
        }
        self.assertFalse(
            shadow.evaluate_release_gates(
                contradictory_mapping,
                contradictory_evidence,
                now="2026-12-17T12:00:00Z",
            )["ready"]
        )
        open_discrepancy = json.loads(json.dumps(report))
        open_discrepancy["discrepancies"] = [
            {
                "id": "open-id",
                "status": "open",
                "owner": None,
                "resolution": None,
            }
        ]
        self.assertFalse(
            shadow.evaluate_release_gates(open_discrepancy, evidence, now="2026-12-17T12:00:00Z")[
                "ready"
            ]
        )
        expiring = json.loads(json.dumps(report))
        expiring["freshness"]["earliest_expiry"] = "2026-12-17T11:00:00Z"
        expiring["freshness"]["expiring_reports"] = 1
        fresh = shadow.evaluate_release_gates(expiring, evidence, now="2026-12-17T10:30:00Z")
        self.assertTrue(fresh["ready"], fresh["blockers"])
        stale_eval = shadow.evaluate_release_gates(expiring, evidence, now="2026-12-17T12:00:00Z")
        self.assertFalse(stale_eval["ready"])
        self.assertIn("freshness_at_evaluation", stale_eval["blockers"])

        template_path = self.root / "evidence-template.json"
        self.assertEqual(
            rehearse.main(
                [
                    "template",
                    "--out",
                    str(template_path),
                    "--now",
                    "2026-12-17T10:00:00Z",
                    "--valid-until",
                    "2026-12-18T00:00:00Z",
                ]
            ),
            0,
        )
        template = json.loads(template_path.read_bytes())
        self.assertEqual(template["schema"], shadow.EVIDENCE_SCHEMA)
        self.assertEqual(set(shadow.EVIDENCE_GATE_KEYS) - set(template), set())
        self.assertNotEqual(rehearse.main(["template", "--out", str(template_path)]), 0)
        evidence_path = self.root / "evidence.json"
        evidence_path.write_bytes(json.dumps(evidence).encode())
        report_path = self.root / "comparison.json"
        report_path.write_bytes(json.dumps(report).encode())
        bundle_path = self.root / "bundle.json"
        self.assertEqual(
            rehearse.main(
                [
                    "bundle",
                    "--comparison",
                    str(report_path),
                    "--evidence",
                    str(evidence_path),
                    "--out",
                    str(bundle_path),
                    "--now",
                    "2026-12-17T12:00:00Z",
                ]
            ),
            0,
        )
        bundle = json.loads(bundle_path.read_bytes())
        self.assertTrue(bundle["go_no_go"]["ready"])
        self.assertTrue(bundle_path.with_name("bundle.json.sha256").is_file())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                go_no_go_cli.main(
                    [
                        "--comparison",
                        str(report_path),
                        "--evidence",
                        str(evidence_path),
                        "--now",
                        "2026-12-17T12:00:00Z",
                    ]
                ),
                0,
            )

    def test_imported_candidate_does_not_satisfy_refresh_coverage(self):
        baseline = self.root / "imported-base"
        candidate = self.root / "imported-cand"
        write_report(
            baseline,
            f"results/owner/model@{A}.json",
            report(repo=REPO, sha=A),
        )
        write_report(
            candidate,
            f"results/owner/model@{A}.json",
            report(repo=REPO, sha=A),
        )
        result = shadow.compare_generations(baseline, candidate)
        self.assertEqual(result["summary"]["matched_imported"], 1)
        self.assertEqual(result["summary"]["matched_generated"], 0)
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])
        self.assertIn(
            "refresh_coverage",
            shadow.go_no_go(result, self._all_evidence())["blockers"],
        )

    def test_public_assessment_evidence_is_accepted(self):
        site = self.root / "public"
        doc = disclosure.project_report(report())
        path = site / "evidence" / "owner" / "model" / A / "public.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(json.dumps(doc).encode())
        (path.with_name("public.sigstore.json")).write_bytes(b"bundle")
        reports, errors = shadow.load_reports_checked(site)
        self.assertEqual(errors, [])
        self.assertEqual(len(reports), 1)
        loaded = reports[0]
        self.assertEqual(loaded["repository"], REPO)
        self.assertEqual(loaded["sha"], A)
        self.assertEqual(loaded["outcome"], "REVIEW")
        self.assertTrue(loaded["complete"])
        self.assertTrue(loaded["pii_redacted"])

    def test_missing_tool_inventory_blocks_favorable_authorization(self):
        baseline = self.root / "tools-base"
        candidate = self.root / "tools-cand"
        write_report(
            baseline,
            f"results/owner/model@{A}.json",
            report(outcome="ALLOW", risk="GREEN", tools={"agent": {"ok": True}}),
        )
        write_report(
            candidate,
            f"evidence/owner/model/{A}/cand.json",
            report(outcome="ALLOW", risk="GREEN", tools={}),
        )
        result = shadow.compare_generations(baseline, candidate)
        self.assertGreaterEqual(result["summary"]["incomplete_favorable"], 1)
        self.assertIn(
            "incomplete_favorable_authorization", {d["kind"] for d in result["discrepancies"]}
        )

    def test_zero_matched_and_status_only_resolution_cannot_pass(self):
        baseline = self.root / "zero-base"
        candidate = self.root / "zero-cand"
        write_report(baseline, f"results/owner/one@{A}.json", report(repo="owner/one", sha=A))
        write_report(
            candidate,
            f"evidence/owner/two/{B}/two.json",
            report(repo="owner/two", sha=B, outcome="ALLOW", risk="GREEN", complete=False),
            bundle=False,
        )
        result = shadow.compare_generations(baseline, candidate)
        self.assertEqual(result["summary"]["matched"], 0)
        self.assertGreaterEqual(result["summary"]["incomplete_favorable"], 1)
        self.assertGreaterEqual(result["summary"]["signature_failures"], 1)
        evidence = self._all_evidence()
        status_only = {d["id"]: {"status": "resolved"} for d in result["discrepancies"]}
        resolved = shadow.compare_generations(baseline, candidate, resolutions=status_only)
        self.assertEqual(
            resolved["summary"]["open_discrepancies"], result["summary"]["discrepancies"]
        )
        gates = shadow.go_no_go(resolved, evidence)
        self.assertFalse(gates["ready"])
        self.assertIn("zero_unexplained_differences", gates["blockers"])

    def _all_evidence(self):
        return {
            "historical_accounted": True,
            "urls_preserved": True,
            "verifier_released": True,
            "trust_migration_tested": True,
            "isolation_demonstrated": True,
            "throughput_demonstrated": True,
            "freshness_approved": True,
            "signed_publication_tested": True,
            "rollback_drills_passed": True,
            "restore_drills_passed": True,
            "operations_owner_agreed": True,
            "monitoring_agreed": True,
            "hosting_limits_agreed": True,
            "retention_agreed": True,
            "budget_agreed": True,
            "domain_tls_checked": True,
            "docs_updated": True,
            "previous_generation_retained": True,
            "approval_recorded": True,
            "signatures_verified": True,
            "shadow_refresh_completed": True,
            "backlog_recovered": True,
            "incident_contact_agreed": True,
            "alerts_tested": True,
            "change_window_recorded": True,
        }

    def _generated_manifest(
        self, site, *, start="2026-12-17T00:00:00Z", end="2026-12-18T00:00:00Z"
    ):
        reports, _errors = shadow.load_reports_checked(site)
        attempts = []
        for index, item in enumerate(reports, start=1):
            attempts.append(
                {
                    "attempt_id": index,
                    "report_digest": (
                        item.get("raw_digest")
                        if item.get("public_derivative") and item.get("raw_digest")
                        else item["report_digest"]
                    ),
                    "repository": item["repository"],
                    "sha": item["sha"],
                    "scanned_at": item.get("scanned_at") or TS,
                    "spec": "spec-v1",
                    "action": item.get("action"),
                    "status": "completed",
                }
            )
        return {
            "schema": shadow.GENERATED_MANIFEST_SCHEMA,
            "schema_version": shadow.GENERATED_MANIFEST_SCHEMA_VERSION,
            "rehearsal_window": {"start": start, "end": end},
            "attempts": attempts,
        }

    def test_saved_comparison_freshness_is_rechecked_at_evaluation(self):
        baseline = self.root / "fresh-base"
        candidate = self.root / "fresh-cand"
        write_report(baseline, f"results/owner/model@{A}.json", report(repo=REPO, sha=A))
        expiring = report(repo=REPO, sha=A)
        expiring["meta"]["expiry"] = "2026-12-17T10:00:01Z"
        write_report(candidate, f"evidence/owner/model/{A}/fresh.json", expiring)
        manifest = self._generated_manifest(candidate)
        result = shadow.compare_generations(
            baseline,
            candidate,
            now="2026-12-17T10:00:00Z",
            post_refresh_dir=baseline,
            generated_manifest=manifest,
        )
        self.assertEqual(result["freshness"]["earliest_expiry"], "2026-12-17T10:00:01Z")
        blocked = shadow.go_no_go(result, self._all_evidence(), now="2026-12-17T10:00:02Z")
        self.assertFalse(blocked["ready"])
        self.assertIn("freshness_at_evaluation", blocked["blockers"])

    def test_manifest_metadata_mismatch_and_post_refresh_conflicts(self):
        baseline = self.root / "meta-base"
        candidate = self.root / "meta-cand"
        write_report(baseline, f"results/owner/model@{A}.json", report(repo=REPO, sha=A))
        write_report(
            candidate,
            f"evidence/owner/model/{A}/cand.json",
            report(repo=REPO, sha=A),
        )
        manifest = self._generated_manifest(candidate)
        manifest["attempts"][0]["repository"] = "owner/other"
        mismatch = shadow.compare_generations(
            baseline,
            candidate,
            post_refresh_dir=baseline,
            generated_manifest=manifest,
        )
        self.assertEqual(mismatch["summary"]["matched_generated"], 0)
        self.assertIn(
            "generated_manifest_mismatch",
            {item["kind"] for item in mismatch["discrepancies"]},
        )
        self.assertFalse(shadow.go_no_go(mismatch, self._all_evidence())["ready"])

        post_site = self.root / "conflict-post"
        candidate2 = self.root / "conflict-cand"
        old = report(repo=REPO, sha=A, outcome="BLOCK", risk="RED")
        old["action"] = "execute"
        old["decision"]["action"] = "execute"
        old["meta"]["action"] = "execute"
        write_report(post_site, f"results/owner/model@{A}.json", old)
        write_report(
            candidate2,
            f"evidence/owner/model/{A}/new.json",
            report(repo=REPO, sha=A, outcome="REVIEW", risk="YELLOW"),
        )
        manifest2 = self._generated_manifest(candidate2)
        conflict = shadow.compare_generations(
            post_site,
            candidate2,
            post_refresh_dir=post_site,
            generated_manifest=manifest2,
        )
        kinds = {item["kind"] for item in conflict["discrepancies"]}
        self.assertIn("post_refresh_action_mismatch", kinds)
        self.assertIn("post_refresh_outcome_mismatch", kinds)
        self.assertFalse(shadow.go_no_go(conflict, self._all_evidence())["ready"])
        # Every post-refresh assessment must be accounted for, not only the
        # latest report for a repository/SHA.
        post_two = self.root / "conflict-post-two"
        write_report(
            post_two,
            f"results/owner/model@{A}/execute.json",
            report(repo=REPO, sha=A, outcome="BLOCK", risk="RED"),
        )
        execute_doc = json.loads((post_two / f"results/owner/model@{A}/execute.json").read_bytes())
        execute_doc["action"] = "execute"
        execute_doc["decision"]["action"] = "execute"
        execute_doc["meta"]["action"] = "execute"
        (post_two / f"results/owner/model@{A}/execute.json").write_bytes(
            json.dumps(execute_doc).encode()
        )
        write_report(
            post_two,
            f"results/owner/model@{A}/download.json",
            report(repo=REPO, sha=A, outcome="REVIEW", risk="YELLOW"),
        )
        two = shadow.compare_generations(
            post_two,
            candidate2,
            post_refresh_dir=post_two,
            generated_manifest=manifest2,
        )
        self.assertIn(
            "post_refresh_unaccounted",
            {item["kind"] for item in two["discrepancies"]},
        )
        self.assertFalse(shadow.go_no_go(two, self._all_evidence())["ready"])
        # Exact execute match must be reserved before considering the
        # download assessment's fallback or mismatch diagnostics.
        candidate3 = self.root / "conflict-cand-execute"
        execute_candidate = report(repo=REPO, sha=A, outcome="BLOCK", risk="RED")
        execute_candidate["action"] = "execute"
        execute_candidate["decision"]["action"] = "execute"
        execute_candidate["meta"]["action"] = "execute"
        write_report(
            candidate3,
            f"evidence/owner/model/{A}/execute.json",
            execute_candidate,
        )
        manifest3 = self._generated_manifest(candidate3)
        comp = shadow.compare_generations(
            post_two,
            candidate3,
            post_refresh_dir=post_two,
            generated_manifest=manifest3,
        )
        self.assertEqual(comp["summary"]["matched_generated_in_refresh"], 1)
        comp_kinds = {item["kind"] for item in comp["discrepancies"]}
        self.assertNotIn("post_refresh_action_mismatch", comp_kinds)
        self.assertNotIn("post_refresh_outcome_mismatch", comp_kinds)
        self.assertNotIn("post_refresh_risk_mismatch", comp_kinds)
        self.assertIn("post_refresh_unaccounted", comp_kinds)
        self.assertTrue(
            any(
                item["kind"] == "post_refresh_unaccounted" and item["action"] == "download"
                for item in comp["discrepancies"]
            )
        )
        self.assertFalse(shadow.go_no_go(comp, self._all_evidence())["ready"])

    def test_copied_history_does_not_satisfy_generated_coverage(self):
        baseline = self.root / "copied-base"
        candidate = self.root / "copied-cand"
        doc = report(repo=REPO, sha=A)
        write_report(baseline, f"results/owner/model@{A}.json", doc)
        write_report(candidate, f"evidence/owner/model/{A}/copied.json", doc)
        unrelated = {
            "schema": shadow.GENERATED_MANIFEST_SCHEMA,
            "schema_version": shadow.GENERATED_MANIFEST_SCHEMA_VERSION,
            "rehearsal_window": {
                "start": "2026-12-17T09:00:00Z",
                "end": "2026-12-17T11:00:00Z",
            },
            "attempts": [
                {
                    "attempt_id": 1,
                    "report_digest": "f" * 64,
                    "repository": "owner/other",
                    "sha": B,
                    "scanned_at": TS,
                    "spec": "spec-v1",
                    "status": "completed",
                }
            ],
        }
        result = shadow.compare_generations(
            baseline,
            candidate,
            post_refresh_dir=baseline,
            generated_manifest=unrelated,
        )
        self.assertEqual(result["summary"]["matched_generated"], 0)
        self.assertGreater(result["summary"]["matched_unknown"], 0)
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])
        self.assertIn(
            "refresh_coverage",
            shadow.go_no_go(result, self._all_evidence())["blockers"],
        )

    def test_post_refresh_inventory_and_generated_manifest_from_db(self):
        path = self.root / "manifest-state.sqlite3"
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE scans(id INTEGER PRIMARY KEY, repo TEXT, sha TEXT, "
            "report_digest TEXT, scanned_at TEXT, spec TEXT, action TEXT, status TEXT)"
        )
        conn.execute(
            "INSERT INTO scans VALUES(1,?,?,?,?,?,?,?)",
            (REPO, A, "a" * 64, TS, "spec-v1", "download", "completed"),
        )
        conn.execute(
            "INSERT INTO scans VALUES(2,?,?,?,?,?,?,?)",
            (REPO, B, "b" * 64, TS, "spec-v1", "download", "failed"),
        )
        conn.execute(
            "INSERT INTO scans VALUES(3,?,?,?,?,?,?,?)",
            (REPO, B, "c" * 64, "2020-01-01T00:00:00Z", "spec-v1", "download", "completed"),
        )
        conn.commit()
        conn.close()
        manifest = shadow.generated_manifest_from_db(
            path,
            since="2026-12-17T09:00:00Z",
            until="2026-12-17T11:00:00Z",
        )
        self.assertEqual(len(manifest["attempts"]), 1)
        self.assertEqual(manifest["attempts"][0]["report_digest"], "a" * 64)
        loaded, digest, window = shadow.load_generated_manifest(manifest)
        self.assertEqual(len(loaded["attempts"]), 1)
        self.assertEqual(len(digest), 64)
        self.assertEqual(window["start"], "2026-12-17T09:00:00Z")

        empty_post = self.root / "empty-post"
        (empty_post / "v1").mkdir(parents=True)
        (empty_post / "v1" / "manifest.json").write_text(
            json.dumps({"schema": "catalog-manifest", "generation": 1})
        )
        baseline = self.root / "pr-base"
        candidate = self.root / "pr-cand"
        write_report(baseline, f"results/owner/model@{A}.json", report(repo=REPO, sha=A))
        write_report(
            candidate,
            f"evidence/owner/model/{A}/new.json",
            report(repo=REPO, sha=A),
        )
        generated = self._generated_manifest(candidate)
        with self.assertRaisesRegex(ValueError, "missing report directories"):
            shadow.compare_generations(
                baseline,
                candidate,
                post_refresh_dir=empty_post,
                generated_manifest=generated,
            )
        (empty_post / "results").mkdir()
        result = shadow.compare_generations(
            baseline,
            candidate,
            post_refresh_dir=empty_post,
            generated_manifest=generated,
        )
        self.assertEqual(result["summary"]["post_refresh_reports"], 0)
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])
        self.assertIn(
            "refresh_coverage",
            shadow.go_no_go(result, self._all_evidence())["blockers"],
        )

    def test_public_assessment_inventory_bypass_is_rejected(self):
        site = self.root / "public-bypass"
        doc = disclosure.project_report(report(outcome="ALLOW", risk="GREEN"))
        doc["coverage"].pop("tool_states", None)
        doc["coverage"]["public_allow_eligible"] = False
        doc["coverage"]["missing_tools"] = []
        doc["coverage"]["missing_checks"] = []
        doc["coverage"]["required_missing"] = []
        path = site / "evidence" / "owner" / "model" / A / "public.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(json.dumps(doc).encode())
        (path.with_name("public.sigstore.json")).write_bytes(b"bundle")
        _, errors = shadow.load_reports_checked(site)
        self.assertIn("invalid_public_coverage", {e["reason"] for e in errors})

    def test_duplicate_candidate_safety_is_checked(self):
        baseline = self.root / "dup-base"
        candidate = self.root / "dup-cand"
        write_report(
            baseline,
            f"results/owner/model@{A}.json",
            report(outcome="REVIEW", risk="YELLOW"),
        )
        older = report(outcome="ALLOW", risk="GREEN", complete=False)
        older["meta"]["scanned_at"] = "2026-12-17T09:00:00Z"
        write_report(
            candidate,
            f"evidence/owner/model/{A}/older.json",
            older,
            bundle=False,
        )
        newer = report(outcome="REVIEW", risk="YELLOW")
        newer["meta"]["scanned_at"] = "2026-12-17T10:00:00Z"
        write_report(candidate, f"evidence/owner/model/{A}/newer.json", newer)
        result = shadow.compare_generations(baseline, candidate)
        self.assertGreaterEqual(result["summary"]["incomplete_favorable"], 1)
        self.assertGreaterEqual(result["summary"]["signature_failures"], 1)
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])

    def test_nonfinite_expiry_blocks_shadow(self):
        for value in (float("inf"), float("nan"), 10**400):
            with self.subTest(value=value):
                doc = report(outcome="ALLOW", risk="GREEN")
                doc["meta"]["expiry"] = value
                write_report(self.candidate, "evidence/invalid.json", doc)
                result = shadow.compare_generations(self.baseline, self.candidate, now=TS)
                self.assertGreater(result["summary"]["expired_evidence"], 0)

    def test_expiry_and_coverage_regressions_do_not_fail_open(self):
        baseline = self.root / "reg-base"
        candidate = self.root / "reg-cand"
        write_report(
            baseline,
            f"results/owner/model@{A}.json",
            report(outcome="REVIEW", risk="YELLOW", tools={"agent": {"ok": True}}),
        )
        expired = report(outcome="ALLOW", risk="GREEN")
        expired["meta"]["expiry"] = "2020-01-01T00:00:00Z"
        write_report(candidate, f"evidence/owner/model/{A}/expired.json", expired)
        result = shadow.compare_generations(baseline, candidate, now=TS)
        self.assertGreaterEqual(result["summary"]["expired_evidence"], 1)
        self.assertIn("expired_evidence", {d["kind"] for d in result["discrepancies"]})
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])
        # Coverage regression on a matched REVIEW is a discrepancy, not a pass.
        base2 = self.root / "cov-base"
        cand2 = self.root / "cov-cand"
        write_report(
            base2,
            f"results/owner/model@{A}.json",
            report(outcome="REVIEW", risk="YELLOW", tools={"agent": {"ok": True}}),
        )
        write_report(
            cand2,
            f"evidence/owner/model/{A}/reg.json",
            report(
                outcome="REVIEW",
                risk="YELLOW",
                tools={"agent": {"ok": True}, "osv": {"ok": False}},
            ),
        )
        cov = shadow.compare_generations(base2, cand2)
        self.assertGreaterEqual(cov["summary"]["coverage_deltas"], 1)
        self.assertIn("coverage_difference", {d["kind"] for d in cov["discrepancies"]})
        self.assertGreaterEqual(cov["summary"]["open_discrepancies"], 1)
        self.assertFalse(shadow.go_no_go(cov, self._all_evidence())["ready"])

    def test_public_spec_differences_and_required_tool_omission(self):
        base_site = self.root / "pub-spec-base"
        cand_site = self.root / "pub-spec-cand"
        base_doc = report(
            outcome="ALLOW", risk="GREEN", tools={"agent": {"ok": True}, "osv": {"ok": True}}
        )
        base_doc["meta"]["ruleset"] = "r1"
        base_doc["meta"]["required_checks"] = ["osv"]
        cand_doc = report(outcome="ALLOW", risk="GREEN", tools={"agent": {"ok": True}})
        cand_doc["meta"]["ruleset"] = "r2"
        cand_doc["meta"]["required_checks"] = ["osv"]
        for site, doc, name in (
            (base_site, disclosure.project_report(base_doc), "base"),
            (cand_site, disclosure.project_report(cand_doc), "cand"),
        ):
            path = site / "evidence" / "owner" / "model" / A / f"{name}.json"
            path.parent.mkdir(parents=True)
            path.write_bytes(json.dumps(doc).encode())
            (path.with_name(f"{name}.sigstore.json")).write_bytes(b"bundle")
        result = shadow.compare_generations(base_site, cand_site)
        self.assertGreaterEqual(result["summary"]["different_specs"], 1)
        self.assertIn("spec_difference", {d["kind"] for d in result["discrepancies"]})
        self.assertGreaterEqual(result["summary"]["incomplete_favorable"], 1)
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])

    def test_publisher_expiry_and_numeric_zero_are_flagged(self):
        from rb_service.publish import Publisher
        from rb_service.db import State
        from rb_service.sources import identity

        base_db = self.root / "base-pub.sqlite3"
        cand_db = self.root / "cand-pub.sqlite3"
        base_site = self.root / "base-pub"
        cand_site = self.root / "cand-pub"
        raw = json.dumps(report(outcome="ALLOW", risk="GREEN")).encode()
        for db, site, expiry in (
            (base_db, base_site, "2030-01-01T00:00:00Z"),
            (cand_db, cand_site, "2020-01-01T00:00:00Z"),
        ):
            pub = Publisher(db, site)
            try:
                pub.observe(REPO, A)
                path = f"evidence/{'/'.join(identity(REPO))}/{A}/{hashlib.sha256(raw).hexdigest()}.json"
                pub._add(REPO, A, raw, b"sig", path, expiry=expiry)
                rid = pub.db.execute(
                    "SELECT id FROM evidence WHERE report=?",
                    (hashlib.sha256(raw).hexdigest(),),
                ).fetchone()[0]
                with pub.db:
                    pub.db.execute(
                        "UPDATE catalog SET chosen=?,dirty=1,generation=generation+1 WHERE repo=?",
                        (rid, REPO),
                    )
                pub.render()
            finally:
                pub.db.close()
        result = shadow.compare_generations(base_site, cand_site, now=TS)
        self.assertGreaterEqual(result["summary"]["expired_evidence"], 1)
        self.assertIn("expired_evidence", {d["kind"] for d in result["discrepancies"]})
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])
        # Numeric zero expiry is expired, not absent.
        zero_base = self.root / "zero-base-exp"
        zero_cand = self.root / "zero-cand-exp"
        doc = report(outcome="ALLOW", risk="GREEN")
        doc["meta"]["expiry"] = 0
        write_report(
            zero_base, f"results/owner/model@{A}.json", report(outcome="ALLOW", risk="GREEN")
        )
        write_report(zero_cand, f"evidence/owner/model/{A}/zero.json", doc)
        zero = shadow.compare_generations(zero_base, zero_cand, now=TS)
        self.assertGreaterEqual(zero["summary"]["expired_evidence"], 1)

    def test_missing_checks_coverage_regression_is_a_discrepancy(self):
        base_site = self.root / "mc-base"
        cand_site = self.root / "mc-cand"
        write_report(
            base_site,
            f"results/owner/model@{A}.json",
            report(outcome="REVIEW", risk="YELLOW"),
        )
        cand = report(outcome="REVIEW", risk="YELLOW")
        cand["decision"]["missing_checks"] = ["osv"]
        write_report(cand_site, f"evidence/owner/model/{A}/mc.json", cand)
        result = shadow.compare_generations(base_site, cand_site)
        self.assertGreaterEqual(result["summary"]["coverage_deltas"], 1)
        self.assertIn("coverage_difference", {d["kind"] for d in result["discrepancies"]})
        self.assertFalse(shadow.go_no_go(result, self._all_evidence())["ready"])

    def test_failed_signing_leaves_pointer_intact(self):
        state = State(self.root / "state.sqlite3")
        self.addCleanup(state.close)
        origin = LocalOrigin(self.root / "origin")
        raw = json.dumps(report()).encode()
        check = disclosure.disclosure_check(raw)
        state.record_observation(REPO, A, observed_at=TS)
        attempt = state.record_scan(
            repo=REPO,
            sha=A,
            scanned_at=TS,
            meta={
                "ruleset": "r",
                "ruleset_version": "1",
                "profile": "balanced",
                "scanned_sha": A,
                "report_digest": check["raw_digest"],
                "action": "download",
                "outcome": "REVIEW",
            },
            verdict="YELLOW",
            counts={},
            complete=True,
            tools_ok=True,
            report_path="results/x.json",
        )
        bindings = state.attempt_bindings(attempt)
        state.record_approval(
            attempt_id=attempt,
            repo=REPO,
            sha=A,
            raw_digest=bindings["raw_digest"],
            disclosure_digest=check["public_digest"],
            reviewer="reviewer",
            policy_revision="p1",
            decision="approved",
            action=bindings["action"],
            scope=bindings["scope"],
            coverage=bindings["coverage"],
            head_generation=1,
            spec_hash=bindings["spec_hash"],
            release_policy="release-1",
        )
        entry = {
            "attempt_id": attempt,
            "repo": REPO,
            "sha": A,
            "action": "download",
            "head_generation": 1,
            "scope": bindings["scope"],
            "coverage": bindings["coverage"],
            "spec_hash": bindings["spec_hash"],
            "release_policy": "release-1",
            "raw_bytes": raw,
            "disclosure_digest": check["public_digest"],
            "raw_digest": check["raw_digest"],
        }

        class FakeSigner:
            def sign(self, data):
                return b"bundle"

            def verify(self, data, bundle):
                return bundle == b"bundle"

        class FailingSigner(FakeSigner):
            def sign(self, data):
                raise ReleaseError("signing_failed")

        first = publish_release(
            state,
            origin,
            FakeSigner(),
            FakeSigner(),
            authority="auth",
            fencing_token="t1",
            entries=[entry],
            now=NOW,
            expected_previous_digest=None,
        )
        pointer_before = origin.pointer()
        with self.assertRaises(ReleaseError) as ctx:
            publish_release(
                state,
                origin,
                FailingSigner(),
                FakeSigner(),
                authority="auth",
                fencing_token="t1",
                entries=[entry],
                now=NOW + 10,
                expected_previous_digest=origin.pointer_digest(),
            )
        self.assertEqual(ctx.exception.code, "signing_failed")
        self.assertEqual(origin.pointer(), pointer_before)
        self.assertEqual(json.loads(origin.pointer())["generation"], first["generation"])


if __name__ == "__main__":
    unittest.main()
