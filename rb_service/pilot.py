"""Private pilot. Serve only the catalog and a redacted heartbeat on loopback."""

import json
import mimetypes
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from .health import components_from_path, measure
from .publish import atomic, encode
from .scheduler import spec_id

GIB = 1024**3
AGE = 1500
FILES = re.compile(
    r"(index\.html|manifest\.json|og\.png|llms\.txt|repo/[-\w.@/]+\.html|(?:history|results|search|manifests|evidence)/[-\w.@/]+\.json|v1/[-\w.@/]+\.json)"
)


def asset(root, url):
    name = unquote(url.partition("?")[0]).removeprefix("/") or "index.html"
    if not FILES.fullmatch(name) or ".." in name.split("/"):
        return None
    path = root / name
    if path.resolve() == path and path.is_file():
        return path


def heartbeat(root):
    try:
        data = json.loads((root / "heartbeat.json").read_bytes())
        if not 0 <= time.time() - data["updated"] < AGE:
            return {"ok": False, "reasons": ["timer_stale"]}
        return data
    except (OSError, ValueError, KeyError, TypeError):
        return {"ok": False, "reasons": ["heartbeat_missing"]}


def readiness(root):
    root = Path(root).resolve()
    db_path = root / "state.sqlite3"
    spec_path = root / "spec.json"
    if not db_path.is_file() or not spec_path.is_file():
        return {
            "ok": False,
            "ready": False,
            "live": True,
            "reasons": ["missing_state_or_spec"],
        }
    try:
        spec = json.loads(spec_path.read_bytes())
        image = spec.get("image") if isinstance(spec, dict) else None
        return components_from_path(
            db_path,
            spec_id(spec_path),
            root=root,
            observer_db=os.getenv("RB_OBSERVER_DB"),
            alert_state=root / "alerts.json",
            image=image,
            require_signed=os.getenv("RB_REQUIRE_SIGNED") == "1",
        )
    except (OSError, ValueError, sqlite3.Error) as exc:
        return {
            "ok": False,
            "ready": False,
            "live": True,
            "reasons": ["readiness_error"],
            "error": type(exc).__name__,
        }


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def do_GET(self):
        if self.headers.get("Host") not in {"localhost:8787", "127.0.0.1:8787"}:
            return self.send_error(403)
        if self.path == "/healthz":
            data = heartbeat(self.server.root)
            self.send_response(200 if data["ok"] else 503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(encode(data))
            return
        if self.path == "/livez":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(encode({"ok": True, "live": True}))
            return
        if self.path == "/readyz":
            data = readiness(self.server.root)
            self.send_response(200 if data.get("ok") else 503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(encode(data))
            return
        path = asset(self.server.root / "site", self.path)
        if not path:
            return self.send_error(404)
        with path.open("rb") as f:
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(path.name)[0])
            self.send_header("Content-Length", str(os.fstat(f.fileno()).st_size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.end_headers()
            if self.command == "GET":
                shutil.copyfileobj(f, self.wfile)

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def usage(root):
    return int(subprocess.check_output(["du", "-sb", str(root)]).split()[0])


def cycle(root):
    started = time.monotonic()

    def record(data):
        data.update(
            updated=int(time.time()),
            duration_seconds=round(time.monotonic() - started, 2),
        )
        atomic(root / "heartbeat.json", encode(data))
        print(json.dumps(data), flush=True)

    free = shutil.disk_usage(root).free
    size = usage(root)
    if free < int(os.getenv("RESERVE_GIB", "32")) * GIB or size >= 2 * GIB:
        record(
            {
                "ok": False,
                "reasons": ["storage_hold"],
                "free_bytes": free,
                "storage_bytes": size,
            }
        )
        return
    db, spec = root / "state.sqlite3", root / "spec.json"
    common = ["--db", db, "--spec", spec]
    py = [sys.executable, "-m"]
    errors = []

    def run(name, cmd, timeout):
        try:
            if subprocess.run(cmd, check=False, timeout=timeout).returncode:
                errors.append(name)
        except subprocess.TimeoutExpired:
            errors.append(name + "_timeout")

    run(
        "discovery",
        [*py, "rb_service.scheduler", root / "tools", *common, "--limit", "3"],
        150,
    )
    if not db.is_file():
        record({"ok": False, "reasons": ["missing_state"]})
        return
    conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    try:
        key = spec_id(spec)
        if conn.execute(
            "SELECT 1 FROM queue WHERE spec=? AND failure IS NULL LIMIT 1", (key,)
        ).fetchone():
            run("scan", ["bash", "ops/scan.sh", root], 235)
        run(
            "stage",
            [
                *py,
                "rb_service.stage",
                *common,
                "--vault",
                root / "vault",
                "--out",
                root / "site",
            ],
            120,
        )
        data = measure(conn, key, AGE)
        data["reasons"].extend(errors)
        data["ok"] = not data["reasons"]
        (failed,) = conn.execute(
            "SELECT coalesce(sum(attempts),0) FROM queue WHERE spec=?", (key,)
        ).fetchone()
        data.update(
            storage_bytes=usage(root),
            free_bytes=free,
            attempts_pending=failed,
            scans=conn.execute(
                "SELECT count(*) FROM scans WHERE spec=?", (key,)
            ).fetchone()[0],
        )
        record(data)
    finally:
        conn.close()


if __name__ == "__main__":
    mode, folder = sys.argv[1:]
    root = Path(folder).resolve()
    if mode == "serve":
        with ThreadingHTTPServer(("127.0.0.1", 8787), Handler) as server:
            server.root = root
            server.serve_forever()
    elif mode == "cycle":
        cycle(root)
    else:
        sys.exit("expected serve or cycle")
