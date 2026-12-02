"""Map older ATT&CK technique IDs to their v20.1 replacements, using MITRE's own `revoked-by` links.

External mappings (CTID NIST and KEV mappings) target older ATT&CK versions (16.1). Some of their technique
IDs were revoked later and replaced by new ones (for example T1562.001 -> T1685). The raw v20.1 STIX bundle
records each replacement as a `revoked-by` relationship, so we follow those links instead of guessing by name.

    from hospital.attack_remap import build_remap
    remap = build_remap()            # {'T1562.001': ('T1685', 'Disable or Modify Tools'), ...}

Deprecated techniques have no replacement and are not in the result; callers must report them as unmatched.
"""
import json
from functools import lru_cache
from pathlib import Path

RAW_STIX = Path(__file__).resolve().parents[2] / "data" / "raw" / "enterprise-attack.json"


def _attack_id(obj):
    return next((r["external_id"] for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


@lru_cache(maxsize=1)
def build_remap(path=RAW_STIX):
    """Return {revoked technique ID: (replacement ID, replacement name)}, following chains of revocations."""
    objects = json.loads(Path(path).read_text())["objects"]
    by_stix = {o["id"]: o for o in objects if "id" in o}
    revoked_by = {r["source_ref"]: r["target_ref"] for r in objects
                  if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by"}
    remap = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or not o.get("revoked"):
            continue
        target, seen = o["id"], set()
        while target in revoked_by and target not in seen:   # follow A -> B -> C to the active technique
            seen.add(target)
            target = revoked_by[target]
        new = by_stix.get(target)
        if new and not new.get("revoked") and not new.get("x_mitre_deprecated"):
            remap[_attack_id(o)] = (_attack_id(new), new["name"])
    return remap
