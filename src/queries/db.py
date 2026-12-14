"""Neo4j connection helpers shared by the notebook and (later) the app.

Login details come from the project .env file, read by the same load_env()
that src/load_neo4j.py uses, so there is one place that knows about .env.
"""
import os
import sys
from pathlib import Path

from neo4j import GraphDatabase

# load_neo4j.py lives one folder up (src/); make it importable however this module is reached.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from load_neo4j import load_env  # noqa: E402


DEFAULT_PASSWORDS = ("neo4j", "password")   # Neo4j's factory login and the most common placeholder


def connect():
    """Open a driver using NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD from .env, and check it works."""
    load_env()
    if os.environ.get("NEO4J_PASSWORD", "") in ("", "PUT_YOUR_PASSWORD_HERE"):
        raise RuntimeError("Set NEO4J_PASSWORD in the project .env file first.")
    # Lock-down (multi-hospital plan, Block D): refuse Neo4j's factory passwords. The message never shows the password.
    if os.environ["NEO4J_PASSWORD"].strip().lower() in DEFAULT_PASSWORDS:
        raise RuntimeError("NEO4J_PASSWORD is a Neo4j default password. Change it in Neo4j and in .env first.")
    driver = GraphDatabase.driver(
        os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )
    driver.verify_connectivity()
    return driver


ATTACK_DATABASE = "neo4j"   # the graded Phase 1 database (ATT&CK only). Never read from .env (plan D2).
FORBIDDEN = ("neo4j", "system")


def database():
    """The ATT&CK-only database used by the graded notebook: always 'neo4j'.

    NEO4J_DATABASE in .env is deliberately ignored (plan D2): a stray environment variable must never
    redirect a query to another database. Hospital databases are always named explicitly instead.
    """
    return ATTACK_DATABASE


def hospital_db(name):
    """Guard for every hospital-layer query, loader and cache (plan D2). Returns the name if it is allowed.

    Allowed: 'hospital' (Willowmere) and 'hospital-<slug>'. Refused, loudly: a missing name, 'neo4j', 'system'
    or anything else, so a hospital function can never quietly read or write the graded database.
    """
    if not isinstance(name, str) or not name.startswith("hospital") or name in FORBIDDEN:
        raise ValueError(f"Not a hospital database: {name!r}. Pass database='hospital' or 'hospital-<slug>'.")
    return name


def run(driver, cypher, database_name=None, **params):
    """Run a Cypher query and return the result as a pandas DataFrame.

    For the ATT&CK-only helpers of the graded notebook: when database_name is omitted, the query runs on
    'neo4j'. Hospital-layer code uses queries.hospital.run, which requires and checks the database name.
    """
    return driver.execute_query(cypher, params, database_=database_name or database(),
                                result_transformer_=lambda r: r.to_df())
