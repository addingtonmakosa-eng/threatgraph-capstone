"""Which hospital databases exist and where each one's CSV folder is (docs/MULTI_HOSPITAL_PLAN.md).

Some app numbers come from files rather than the graph (the researched control costs in control_costs.csv),
so the app must find the right folder for the database it shows. A name it doesn't know raises an error,
never falls back to Willowmere's files: showing the wrong hospital silently is the worst bug we can have.

Block A knows two databases: `hospital` (Willowmere, hand-built CSVs) and the scratch copy `hospital-g1test`
built from the same CSVs for gate G1a. Block B adds profiles/registry.yaml for compiled hospitals.
"""
from pathlib import Path

from . import db

PROJECT = Path(__file__).resolve().parents[2]
WILLOWMERE_DATA = PROJECT / "data" / "hospital"
DEFAULT_DATABASE = "hospital"
KNOWN = {"hospital": WILLOWMERE_DATA, "hospital-g1test": WILLOWMERE_DATA}


def data_dir(database):
    """The CSV folder a hospital database was built from."""
    database = db.hospital_db(database)
    if database not in KNOWN:
        raise KeyError(f"No data folder registered for {database!r}")
    return KNOWN[database]
