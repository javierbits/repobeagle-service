import sqlite3
import unittest
from datetime import UTC, datetime
from unittest.mock import patch

from rb_service import hub, observe

NOW = 1800000000
NEXT = observe.FIRST + "&cursor=2"


def item(name="a", ts=NOW, sha="a", **fields):
    d = {
        "id": "owner/" + name,
        "lastModified": datetime.fromtimestamp(ts, UTC).isoformat(),
        "createdAt": datetime.fromtimestamp(NOW - 86400, UTC).isoformat(),
        "sha": sha * 40,
        "private": False,
        "gated": False,
        "disabled": False,
    }
    return {**d, **fields}


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def test_isolated_replay_and_visibility(self):
        def load(url):
            return [
                item(),
                item(),
                item("b", gated="auto"),
                item("c", private=True),
                item("d", disabled=True),
                item("e", private=None),
                item("f", ts=NOW + 123456),
                item("g", createdAt=datetime.fromtimestamp(NOW, UTC).isoformat()),
            ], None

        result = observe.observe(self.db, NOW, load)
        self.assertEqual(
            (
                result["first_seen"],
                result["skipped"],
                result["future_rows"],
                result["created_since_start"],
            ),
            (2, 4, 1, 1),
        )
        self.assertEqual(result["watermark"], NOW)
        result = observe.observe(self.db, NOW + 60, load)
        self.assertEqual(result["changes"], 0)
        names = {
            r[0]
            for r in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertEqual(names, {"passes", "models", "progress"})

    def test_resume_error_and_overlap(self):
        observe.observe(self.db, NOW, lambda url: ([item()], NEXT), cap=1)

        def fail(url):
            self.assertEqual(url, NEXT)
            raise hub.HubError("HTTP 429")

        result = observe.observe(self.db, NOW + 20, fail)
        self.assertEqual(result["failures"], 1)
        self.assertEqual(result["watermark"], NOW - 600)

        def resume(url):
            self.assertEqual(url, NEXT)
            return [item("b", ts=NOW - 590)], None

        result = observe.observe(self.db, NOW + 40, resume)
        self.assertEqual(result["watermark"], NOW)
        self.assertEqual(result["first_seen"], 2)
        result = observe.observe(
            self.db,
            NOW + 90,
            lambda url: (
                [
                    item(ts=NOW + 60, sha="c"),
                    item("c", ts=NOW - 290),
                    item("d", ts=NOW - 301),
                ],
                NEXT,
            ),
        )
        self.assertEqual((result["first_seen"], result["changes"]), (3, 1))
        self.assertEqual(
            observe.observe(self.db, NOW + observe.WEEK, fail), {"status": "finished"}
        )

    @patch("rb_service.hub._get")
    def test_no_external_cursor(self, get):
        with self.assertRaises(ValueError):
            observe.fetch("https://example.org/api/models?cursor=abc")
        get.assert_not_called()
