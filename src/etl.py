"""ThreatGraph ETL: parse MITRE ATT&CK Enterprise (STIX 2.1) into node and relationship CSVs.

Usage:
    python src/etl.py data/raw/enterprise-attack.json data/processed

Output (in the processed folder):
    nodes_<Label>.csv      one file per node label
    rels.csv               all relationships (start_id, type, end_id)
    summary.json           ATT&CK version and row counts, for validation after loading
"""
import csv
import json
import sys
from collections import Counter
from pathlib import Path

# STIX object type -> graph label
TYPE_TO_LABEL = {
    "intrusion-set": "Group",
    "campaign": "Campaign",
    "attack-pattern": "Technique",
    "x-mitre-tactic": "Tactic",
    "malware": "Software",
    "tool": "Software",
    "course-of-action": "Mitigation",
}

# STIX relationship_type -> graph relationship type
REL_MAP = {
    "uses": "USES",
    "mitigates": "MITIGATES",
    "subtechnique-of": "SUBTECHNIQUE_OF",
    "attributed-to": "ATTRIBUTED_TO",
}


def is_active(obj):
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def attack_id(obj):
    """Return the readable ATT&CK ID (e.g. T1566, G0016) from external_references."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url", "")
    return None, ""


def clean(text):
    return " ".join((text or "").split())


def main(src, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    bundle = json.loads(Path(src).read_text())
    objects = bundle["objects"]

    version = next(
        (o.get("x_mitre_version") for o in objects if o["type"] == "x-mitre-collection"), "unknown"
    )

    # ---- Nodes ----
    nodes = {label: {} for label in set(TYPE_TO_LABEL.values())}
    stix_to_id = {}          # STIX UUID -> ATT&CK ID, only for kept objects
    tactic_by_shortname = {}  # e.g. "initial-access" -> TA0001

    for o in objects:
        label = TYPE_TO_LABEL.get(o["type"])
        if not label or not is_active(o):
            continue
        aid, url = attack_id(o)
        if not aid:
            continue
        row = {
            "id": aid,
            "name": clean(o.get("name")),
            "url": url,
            "description": clean(o.get("description"))[:500],
        }
        if label == "Technique":
            row["is_subtechnique"] = bool(o.get("x_mitre_is_subtechnique", False))
            row["platforms"] = ";".join(o.get("x_mitre_platforms", []))
            row["tactics"] = ";".join(
                p["phase_name"] for p in o.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            )
        elif label == "Software":
            row["software_type"] = o["type"]  # malware or tool
            row["platforms"] = ";".join(o.get("x_mitre_platforms", []))
        elif label == "Group":
            row["aliases"] = ";".join(a for a in o.get("aliases", []) if a != o.get("name"))
        elif label == "Campaign":
            row["first_seen"] = o.get("first_seen", "")
            row["last_seen"] = o.get("last_seen", "")
        elif label == "Tactic":
            row["shortname"] = o.get("x_mitre_shortname", "")
            tactic_by_shortname[row["shortname"]] = aid

        if aid in nodes[label]:
            continue
        nodes[label][aid] = row
        stix_to_id[o["id"]] = (aid, label)

    # ---- Relationships ----
    rels = set()
    skipped = Counter()
    for o in objects:
        if o["type"] != "relationship" or not is_active(o):
            continue
        rtype = REL_MAP.get(o["relationship_type"])
        if not rtype:
            skipped[o["relationship_type"]] += 1
            continue
        src_node = stix_to_id.get(o["source_ref"])
        dst_node = stix_to_id.get(o["target_ref"])
        if not src_node or not dst_node:
            skipped["endpoint_not_kept"] += 1  # points to a revoked/deprecated/unmodelled object
            continue
        rels.add((src_node[0], src_node[1], rtype, dst_node[0], dst_node[1]))

    # Technique -> Tactic from kill-chain phases
    for t in nodes["Technique"].values():
        for short in filter(None, t["tactics"].split(";")):
            if short in tactic_by_shortname:
                rels.add((t["id"], "Technique", "PART_OF", tactic_by_shortname[short], "Tactic"))

    # ---- Write ----
    for label, rows in nodes.items():
        rows = sorted(rows.values(), key=lambda r: r["id"])
        with open(out / f"nodes_{label}.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    with open(out / "rels.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["start_id", "start_label", "type", "end_id", "end_label"])
        w.writerows(sorted(rels))

    rel_counts = Counter(f"({s})-[:{t}]->({e})" for _, s, t, _, e in rels)
    summary = {
        "attack_version": version,
        "source_file": str(src),
        "node_counts": {k: len(v) for k, v in sorted(nodes.items())},
        "relationship_counts": dict(sorted(rel_counts.items())),
        "relationships_total": len(rels),
        "relationships_skipped": dict(skipped),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
