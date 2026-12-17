"""Synchronize observed revisions and optionally sign an explicitly reviewed test report."""

import argparse
from pathlib import Path

from .db import State
from .publish import Publisher
from .scheduler import spec_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--spec", required=True)
    parser.add_argument("--vault", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--attempt", type=int)
    parser.add_argument("--digest")
    parser.add_argument("--raw", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    approval = (args.attempt, args.digest, args.raw, args.key, args.public_key)
    if any(approval) and not all(approval):
        parser.error(
            "approval requires --attempt, --digest, --raw, --key and --public-key"
        )
    if not args.db.is_file():
        parser.error("missing scan database")
    for path in (args.db, args.vault, args.key, args.raw):
        if path and path.resolve().is_relative_to(args.out.resolve()):
            parser.error("keep private files outside the staged site")
    args.vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    state = State(args.db, spec_id(args.spec))
    pub = Publisher(args.vault / "publisher.sqlite3", args.out)
    try:
        pub.sync(state)
        if args.attempt:
            pub.approve(state, *approval)
        print("rendered", pub.render(full=args.full))
    finally:
        pub.db.close()
        state.close()


if __name__ == "__main__":
    main()
