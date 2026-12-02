# ThreatGraph: Mapping Hacker Playbooks with Neo4j and Graph Data Science

DAV-6500 Capstone, Fall 2026. Team: Addington Makosa, Nicolette Mtisi.

## Folders
- `data/raw/`: MITRE ATT&CK Enterprise STIX 2.1 bundle (`enterprise-attack.json`, v20.1, downloaded 2026-11-30)
- `data/processed/`: ETL output (node CSVs, `rels.csv`, `summary.json`)
- `src/etl.py`: parses STIX into nodes and relationships, dropping revoked and deprecated objects
- `src/load_neo4j.py`: loads the CSVs into Neo4j, creates uniqueness constraints and validates the counts
- `notebooks/`: analysis notebook (EDA, deeper Cypher, GDS)
- `docs/`: proposal

## Run
```bash
~/capstone-venv/bin/python src/etl.py data/raw/enterprise-attack.json data/processed
NEO4J_PASSWORD=... ~/capstone-venv/bin/python src/load_neo4j.py data/processed
```

## Graph (ATT&CK v20.1)
| Nodes | Count | Relationships | Count |
|---|---|---|---|
| Group | 178 | (Software)-[:USES]->(Technique) | 11,608 |
| Software | 842 | (Group)-[:USES]->(Technique) | 4,815 |
| Technique | 706 | (Mitigation)-[:MITIGATES]->(Technique) | 1,477 |
| Campaign | 57 | (Campaign)-[:USES]->(Technique) | 1,213 |
| Mitigation | 44 | (Group)-[:USES]->(Software) | 1,166 |
| Tactic | 15 | (Technique)-[:PART_OF]->(Tactic) | 881 |
| | | (Technique)-[:SUBTECHNIQUE_OF]->(Technique) | 479 |
| | | (Campaign)-[:USES]->(Software) | 173 |
| | | (Campaign)-[:ATTRIBUTED_TO]->(Group) | 26 |
| **Total** | **1,842** | **Total** | **21,838** |
