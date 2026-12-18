"""Evaluate a saved shadow comparison and versioned rehearsal evidence.

This command is read-only: it never signs, promotes, publishes or contacts a
production host. Any missing, malformed, stale or contradictory evidence is a
blocker.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rb_service import shadow


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        report = json.loads(args.comparison.read_bytes())
        evidence = json.loads(args.evidence.read_bytes())
    except (OSError, ValueError) as exc:
        print(json.dumps({"ready": False, "error": str(exc)}, sort_keys=True))
        return 2
    result = shadow.evaluate_release_gates(report, evidence, now=args.now, require_template=True)
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
