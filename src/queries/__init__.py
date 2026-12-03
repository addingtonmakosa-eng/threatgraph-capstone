"""Shared helpers for the ThreatGraph notebook (and, from Phase 3, the Streamlit app).

Phase 1 keeps every Cypher query visible in the notebook (the rubric asks for it),
so its helpers are small: the database connection, the healthcare profile IDs,
greedy mitigation coverage and GDS cleanup.

From Phase 3, hospital-layer queries used by both Hospital_Layer.ipynb and the app
live in hospital.py (Cypher kept in constants, so the notebook can print it),
and the exposure score in exposure.py.
"""
