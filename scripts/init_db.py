"""Initialize the scan-history database."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import get_settings  # noqa: E402
from app.db.database import Database  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Initialize LinkGuard database tables")
    parser.add_argument(
        "--database-url",
        default=None,
        help="Override LINKGUARD_DATABASE_URL (e.g. mysql+pymysql://...)",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    database_url = args.database_url or settings.database_url
    database = Database(database_url, echo=settings.database_echo)
    database.init()
    print(f"Initialized database: {database_url}")
    print(f"Backend: {database.engine.dialect.name}")
    database.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
