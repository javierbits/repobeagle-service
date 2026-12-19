"""Authenticated local manual requests and policy/advisory invalidation."""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path

from .db import State, utcnow


def record_request(
    state: State,
    *,
    request_id: str,
    operator: str,
    reason: str,
    repo: str,
    action: str | None = None,
    spec: str | None = None,
    now: str | None = None,
) -> dict[str, object]:
    if not request_id or not operator or not reason:
        raise ValueError("request id, operator and reason are required")
    row_id = state.record_manual_request(
        request_id=request_id,
        operator=operator,
        reason=reason,
        repo=repo,
        action=action,
        spec=spec,
        now=now or utcnow(),
    )
    return {
        "id": row_id,
        "request_id": request_id,
        "operator": operator,
        "repo": repo,
        "action": action,
        "spec": spec,
    }


def apply_spec_change(
    state: State,
    *,
    old_spec: str,
    new_spec: str,
    reason: str,
    action: str | None = None,
    now: str | None = None,
) -> dict[str, object]:
    if not old_spec or not new_spec or not reason:
        raise ValueError("old spec, new spec and reason are required")
    stamp = now or utcnow()
    migrated = state.migrate_spec_queue(old_spec, new_spec, now=stamp)
    result = state.mark_policy_change(old_spec, new_spec, reason=reason, action=action, now=stamp)
    return {
        **result,
        "queue_migrated": migrated,
        "old_spec": old_spec,
        "new_spec": new_spec,
        "reason": reason,
    }


def apply_policy_change(
    state: State,
    *,
    old_spec: str | None,
    new_spec: str,
    reason: str,
    action: str | None = None,
    now: str | None = None,
) -> dict[str, object]:
    if not new_spec or not reason:
        raise ValueError("new spec and reason are required")
    result = state.mark_policy_change(
        old_spec, new_spec, reason=reason, action=action, now=now or utcnow()
    )
    return {**result, "old_spec": old_spec, "new_spec": new_spec, "reason": reason}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--spec", default="legacy")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("request")
    sp.add_argument("--request-id", required=True)
    sp.add_argument("--operator", default=getpass.getuser())
    sp.add_argument("--reason", required=True)
    sp.add_argument("--repo", required=True)
    sp.add_argument("--action")
    sp.add_argument("--target-spec")
    sp = sub.add_parser("policy-change")
    sp.add_argument("--old-spec")
    sp.add_argument("--new-spec", required=True)
    sp.add_argument("--reason", required=True)
    sp.add_argument("--action")
    sp = sub.add_parser("spec-change")
    sp.add_argument("--old-spec", required=True)
    sp.add_argument("--new-spec", required=True)
    sp.add_argument("--reason", required=True)
    sp.add_argument("--action")
    args = parser.parse_args(argv)
    state = State(args.db, args.spec)
    try:
        if args.cmd == "request":
            out = record_request(
                state,
                request_id=args.request_id,
                operator=args.operator,
                reason=args.reason,
                repo=args.repo,
                action=args.action,
                spec=args.target_spec,
            )
        elif args.cmd == "spec-change":
            out = apply_spec_change(
                state,
                old_spec=args.old_spec,
                new_spec=args.new_spec,
                reason=args.reason,
                action=args.action,
            )
        else:
            out = apply_policy_change(
                state,
                old_spec=args.old_spec,
                new_spec=args.new_spec,
                reason=args.reason,
                action=args.action,
            )
    finally:
        state.close()
    print(json.dumps(out, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
