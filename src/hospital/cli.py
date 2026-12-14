"""Shared command-line options for the hospital-layer loaders (plan D2: the database is always named explicitly).

Every loader takes:
    --database NAME   required: 'hospital' (Willowmere) or 'hospital-<slug>'; checked by db.hospital_db,
                      so 'neo4j' (the graded database) and 'system' are refused
    --data DIR        folder with the hospital's CSVs (default data/hospital, Willowmere's hand-built files)
    --reports DIR     where the join/check reports go (default <data>/reports), so a scratch build never
                      overwrites Willowmere's reports
"""
import argparse
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402

DEFAULT_DATA = PROJECT / "data" / "hospital"


def _database(name):
    try:
        return db.hospital_db(name)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def parse(description, flags=()):
    """Parse --database (required), --data, --reports, plus simple on/off flags such as '--reset'."""
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("--database", required=True, type=_database, help="hospital or hospital-<slug> (required)")
    ap.add_argument("--data", type=Path, default=DEFAULT_DATA, help="folder with the hospital CSVs")
    ap.add_argument("--reports", type=Path, default=None, help="report folder (default <data>/reports)")
    for f in flags:
        ap.add_argument(f, action="store_true")
    args = ap.parse_args()
    args.data = args.data.resolve()
    args.reports = (args.reports or args.data / "reports").resolve()
    return args
