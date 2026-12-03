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


def connect():
    """Open a driver using NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD from .env, and check it works."""
    load_env()
    if os.environ.get("NEO4J_PASSWORD", "") in ("", "PUT_YOUR_PASSWORD_HERE"):
        raise RuntimeError("Set NEO4J_PASSWORD in the project .env file first.")
    driver = GraphDatabase.driver(
        os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"]),
    )
    driver.verify_connectivity()
    return driver


def database():
    """Database name (Neo4j's default is 'neo4j'); NEO4J_DATABASE in .env overrides it."""
    return os.environ.get("NEO4J_DATABASE", "neo4j")


def run(driver, cypher, database_name=None, **params):
    """Run a Cypher query and return the result as a pandas DataFrame.

    database_name names the database explicitly (the hospital layer always passes 'hospital');
    when omitted, database() decides, as in Phase 1.
    """
    return driver.execute_query(cypher, params, database_=database_name or database(),
                                result_transformer_=lambda r: r.to_df())
