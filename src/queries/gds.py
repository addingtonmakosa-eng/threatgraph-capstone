"""GDS housekeeping shared by the notebook and (later) the app.

GDS algorithms run on in-memory copies of the graph ("projections"). They take up memory
until dropped, and creating one with a name that already exists fails, so every analysis
drops its projections when it finishes, and again before it starts in case an earlier run
stopped halfway.
"""
from . import db

PREFIX = "tg_"  # every ThreatGraph projection name starts with this, so cleanup never touches anything else


def drop_graph(driver, name, database_name=None):
    """Drop one in-memory projection if it exists (no error if it doesn't)."""
    db.run(driver, "CALL gds.graph.drop($name, false) YIELD graphName RETURN graphName", database_name, name=name)


def drop_all(driver, database_name=None):
    """Drop every ThreatGraph projection; return the names dropped."""
    names = db.run(driver, "CALL gds.graph.list() YIELD graphName RETURN graphName", database_name)
    names = [n for n in names.get("graphName", []) if n.startswith(PREFIX)]
    for n in names:
        drop_graph(driver, n, database_name)
    return names


def list_graphs(driver, database_name=None):
    """Names of the projections currently in memory."""
    df = db.run(driver, "CALL gds.graph.list() YIELD graphName RETURN graphName", database_name)
    return list(df.get("graphName", []))
