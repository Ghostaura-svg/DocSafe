"""Controlled CLI command to rotate document DEK wrapping to a new master key version.

Usage (from backend/):
    python -m app.cli.rotate_keys --target-version 2 --dry-run
    python -m app.cli.rotate_keys --target-version 2
"""

import argparse
import sys

from app.core.config import settings
from app.database.session import SessionLocal
from app.services.key_rotation_service import rotate_master_keys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rewrap DocuSafe document DEKs under a new master key version."
    )
    parser.add_argument(
        "--target-version",
        type=int,
        default=settings.active_master_key_version,
        help="Target master key version configured in MASTER_ENCRYPTION_KEYS.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify unwrapping and rewrapping without writing database changes.",
    )
    args = parser.parse_args(argv)

    with SessionLocal() as db:
        try:
            report = rotate_master_keys(
                db,
                target_version=args.target_version,
                dry_run=args.dry_run,
            )
        except Exception as exc:
            print(f"Key rotation aborted: {exc}", file=sys.stderr)
            return 1

    mode = "DRY-RUN" if report.dry_run else "COMMITTED"
    print(
        f"Key rotation [{mode}] target_version=v{report.target_version}: "
        f"examined={report.total_examined}, rotated={report.rotated}, "
        f"already_at_target={report.already_at_target}, failed={report.failed}"
    )
    return 0 if report.failed == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
