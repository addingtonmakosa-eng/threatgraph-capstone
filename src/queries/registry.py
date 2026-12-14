"""Which hospital databases exist, what each is called and where its CSV folder is (profiles/registry.yaml).

Some app numbers come from files rather than the graph (the researched control costs in control_costs.csv, a
compiled hospital's budget.json), so the app must find the right folder for the database it shows. A name the
registry doesn't know raises an error and never falls back to Willowmere's files: showing the wrong hospital
silently is the worst bug we can have.

Willowmere (`hospital`) is listed by hand; src/hospital/build_hospital.py --profile adds compiled hospitals.
"""
from pathlib import Path

import yaml

from . import db

PROJECT = Path(__file__).resolve().parents[2]
REGISTRY = PROJECT / "profiles" / "registry.yaml"
DEFAULT_DATABASE = "hospital"


def entries():
    """Every registered hospital, in file order (Willowmere first). Read fresh each call: the file is tiny and the
    builder may have added a hospital since the app started."""
    rows = yaml.safe_load(REGISTRY.read_text())["hospitals"]
    for r in rows:
        db.hospital_db(r["database"])          # every entry must be a valid hospital database name
    return rows


def entry(database):
    database = db.hospital_db(database)
    for r in entries():
        if r["database"] == database:
            return r
    raise KeyError(f"{database!r} is not in {REGISTRY.relative_to(PROJECT)}")


def databases():
    return [r["database"] for r in entries()]


def data_dir(database):
    """The CSV folder a hospital database was built from."""
    return PROJECT / entry(database)["data"]


def register(database, **fields):
    """Add or update one compiled hospital (never Willowmere's hand-built entry)."""
    database = db.hospital_db(database)
    assert database != DEFAULT_DATABASE, "Willowmere's entry is maintained by hand"
    doc = yaml.safe_load(REGISTRY.read_text())
    rows = [r for r in doc["hospitals"] if r["database"] != database]
    rows.append({"database": database, **fields})
    doc["hospitals"] = rows
    header = "".join(line + "\n" for line in REGISTRY.read_text().splitlines() if line.startswith("#"))
    REGISTRY.write_text(header + yaml.safe_dump(doc, sort_keys=False, width=120, allow_unicode=True))


def unregister(database):
    """Remove one compiled hospital's entry (used when its database is dropped). Never Willowmere's."""
    database = db.hospital_db(database)
    assert database != DEFAULT_DATABASE, "Willowmere's entry is maintained by hand"
    doc = yaml.safe_load(REGISTRY.read_text())
    doc["hospitals"] = [r for r in doc["hospitals"] if r["database"] != database]
    header = "".join(line + "\n" for line in REGISTRY.read_text().splitlines() if line.startswith("#"))
    REGISTRY.write_text(header + yaml.safe_dump(doc, sort_keys=False, width=120, allow_unicode=True))
