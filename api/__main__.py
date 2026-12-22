"""Run the read API on loopback only (for the outbound Cloudflare Tunnel)."""

from __future__ import annotations

import os
import sys


def main() -> int:
    raw_port = os.environ.get("RB_API_PORT", "8080")
    try:
        port = int(raw_port)
    except ValueError:
        print("RB_API_PORT must be an integer", file=sys.stderr)
        return 2
    if not 1 <= port <= 65535:
        print("RB_API_PORT must be between 1 and 65535", file=sys.stderr)
        return 2
    try:
        import uvicorn
    except ImportError:
        print(
            "API dependencies are not installed; install api/requirements.txt "
            "in an isolated environment",
            file=sys.stderr,
        )
        return 1
    uvicorn.run(
        "api.app:app",
        host="127.0.0.1",
        port=port,
        log_level="info",
        proxy_headers=False,
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
