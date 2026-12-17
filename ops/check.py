"""Offline restore checks, run with python3 -m ops.check <restored-folder>."""

import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path

from rb_service.pilot import asset


def verify(root):
    for name in ("state.sqlite3", "vault/archive.sqlite3", "vault/publisher.sqlite3"):
        db = sqlite3.connect((root / name).as_uri() + "?mode=ro", uri=True)
        try:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError(name)
            if name == "state.sqlite3":
                for path, h in db.execute(
                    "SELECT report_path,report_digest FROM scans"
                ):
                    if (
                        hashlib.sha256((root / "raw" / path).read_bytes()).hexdigest()
                        != h
                    ):
                        raise ValueError(path)
        finally:
            db.close()
    site = root / "site"

    def read(name):
        p = asset(site, name)
        if p is None:
            raise ValueError(name)
        return p.read_text()

    pages = links = 0
    read("index.html")
    for shard in json.loads(read("manifest.json"))["shards"].values():
        for entry in json.loads(read(shard)):
            html = read(entry["page"])
            pages += 1
            for href in re.findall('href="([^"]+)"', html):
                if not asset(site, href):
                    raise ValueError(href)
                links += 1
    if not pages:
        raise ValueError("empty catalog")
    print(f"Checked {pages} pages and {links} links")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
