"""Incident triage (app screen 3): "we see these attacker steps; who does this look like, and what comes next?"

Four answers, all from the `hospital` database (read-only):

1. Likely groups: compare the observed techniques with each ATT&CK group's techniques.
   - matched = |observed ∩ group|: how many of the observed techniques the group is known to use;
   - Jaccard = |observed ∩ group| / |observed ∪ group|, the same measure as Phase 1's GDS Node Similarity.
   Default ranking: matched first, Jaccard to break ties. Jaccard alone favours groups ATT&CK knows little
   about (a group recorded with 29 techniques beats one recorded with 95 even when it matches fewer of what
   was observed), and how many techniques ATT&CK records for a group reflects how much has been published
   about it, not how it behaves. In the demo scenario, Jaccard alone ranks Storm-1811 58th although it is
   known to use all 8 observed techniques. rank_by="jaccard" gives the plain Jaccard ranking.
   Both are computed in Python, because the analyst's
   selection is not a node in the graph: GDS compares nodes inside a projection, so we would have to write a
   temporary "incident" node into the database, and the app is read-only.
   Two differences from Phase 1, both because an analyst records techniques, not tools:
   - a group's techniques include those of the software it uses (Group-USES->Software-USES->Technique);
   - comparison is at the technique level: a sub-technique counts as its parent (T1566.004 -> T1566),
     so "Phishing" and "Spearphishing Voice" match.
   Groups with fewer than MIN_GROUP_TECHNIQUES techniques are skipped (thin data, like Phase 1's degreeCutoff).
   A high score means "resembles", never "is": many groups share the same common techniques.

2. Their usual next steps: techniques the top groups use, not observed yet, in a tactic later than the
   furthest stage reached so far (ATT&CK matrix order). "Likely, not certain": ATT&CK records which
   techniques a group uses, not the order it uses them in.

3. At risk here: our systems those next steps can run on (technique platforms vs product platforms, the same
   rule as the coverage figures), which of those steps no implemented control covers there, and the clinical
   services that need each system (directly or through systems that depend on it).

4. First actions: a short, explicit rule list (FIRST_ACTION_RULES) triggered by what was observed and what
   is likely next, filled in with the at-risk systems and the state of our controls.
"""
import pandas as pd

from .hospital import run

# The column order of the ATT&CK Enterprise matrix (x-mitre-matrix tactic_refs in data/raw/enterprise-attack.json, v20.1)
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
                "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]
TACTIC_NAMES = {"reconnaissance": "Reconnaissance", "resource-development": "Resource Development",
                "initial-access": "Initial Access", "execution": "Execution", "persistence": "Persistence",
                "privilege-escalation": "Privilege Escalation", "stealth": "Stealth",
                "defense-impairment": "Defense Impairment", "credential-access": "Credential Access",
                "discovery": "Discovery", "lateral-movement": "Lateral Movement", "collection": "Collection",
                "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact"}
# Tactics that never count as "stage reached":
# - Impact is the end goal (and ATT&CK files Email Bombing under Impact although Storm-1811 uses it at the very
#   start, as the lure for a fake help-desk call);
# - Command and Control runs for the whole intrusion (a remote-access tool is C2 from the first minute).
NOT_A_STAGE = {"impact", "command-and-control"}
MIN_GROUP_TECHNIQUES = 10
TOP_GROUPS = 5

# Demo scenarios: intrusions caught mid-way (before lateral movement and encryption), each built from public
# reporting, never from ATT&CK's own group pages. They are simulated: not an incident at any real hospital.
# `note` says honestly how independent the scenario is from ATT&CK's records (see PROJECT_CONTEXT, step 3.4).
DEMO_SCENARIOS = {
    "black_basta": {
        "button": "Load demo scenario",
        "title": "a Black Basta-style intrusion caught mid-way",
        # CISA/FBI/HHS advisory AA24-131A (May 2024, which names healthcare) and Microsoft's May 2024 report on
        # Storm-1811: email bombing, then a fake help-desk call that talks the user into a Quick Assist session.
        "techniques": {
            "T1667": "Staff inbox flooded with thousands of sign-up emails (email bombing)",
            "T1566.004": "Then a Teams call from a fake 'IT help desk' offering to fix it (voice phishing)",
            "T1219.002": "User gave the caller a Quick Assist remote session",
            "T1059.001": "PowerShell run on the workstation during the session",
            "T1105": "Tools downloaded onto the workstation",
            "T1087.002": "Domain account lookups (net group 'Domain Admins')",
            "T1018": "Network scan of internal hosts (SoftPerfect-style scanner)",
            "T1003.001": "Credential dumping from LSASS memory flagged by EDR",
        },
        "sources": [
            ("CISA/FBI/HHS/MS-ISAC #StopRansomware: Black Basta (AA24-131A)",
             "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-131a"),
            ("Microsoft Threat Intelligence: Threat actors misusing Quick Assist in social engineering attacks "
             "(May 2024)", "https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-"
                           "assist-in-social-engineering-attacks-leading-to-ransomware/"),
        ],
        "note": "ATT&CK's records for Storm-1811 and Black Basta come from the same kind of reporting, so "
                "Storm-1811 matching first is expected: it shows the method works, it does not attribute anything.",
    },
    "akira": {
        "button": "Load Akira scenario",
        "title": "an Akira-style intrusion caught mid-way",
        # CISA/FBI/EC3/NCSC-NL advisory AA24-109A (Apr 2024, updated Nov 13, 2025), Initial Access to Discovery.
        "techniques": {
            "T1110.003": "Bursts of failed VPN logins across many accounts (password spraying)",
            "T1133": "Then a successful login to the VPN, which has no MFA for that group of users",
            "T1078": "The login uses a real staff account's password",
            "T1136.002": "A new domain account 'itadm' created and added to admin groups",
            "T1003.001": "Credential dumping from LSASS memory (Mimikatz)",
            "T1016": "Network scanning with Advanced IP Scanner",
            "T1482": "Domain trust lookups (nltest /domain_trusts)",
            "T1219": "AnyDesk installed on a server to keep access",
        },
        "sources": [
            ("CISA/FBI/EC3/NCSC-NL #StopRansomware: Akira Ransomware (AA24-109A, updated Nov 2025)",
             "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a"),
        ],
        "note": "Built from CISA's advisory, not from ATT&CK. ATT&CK's Akira group cites that advisory for only "
                "4 of its technique links (most come from Cisco, Arctic Wolf and Secureworks reporting), so this "
                "is a partly independent check. Akira ranks 3rd: the two groups above it match all 8 steps only "
                "because ATT&CK records 114 and 135 techniques for them.",
    },
}
DEMO_SCENARIO = DEMO_SCENARIOS["black_basta"]["techniques"]   # the default demo (presentation)


TECHNIQUES_Q = """
MATCH (t:Technique)
RETURN t.id AS technique, t.name AS name, t.tactics AS tactics, t.is_subtechnique AS is_sub,
       [(t)-[:SUBTECHNIQUE_OF]->(p:Technique) | p.name][0] AS parent_name
ORDER BY technique
"""
GROUP_TECHNIQUES_Q = """
MATCH (g:Group)
OPTIONAL MATCH (g)-[:USES]->(t:Technique)
WITH g, collect(DISTINCT t.id) AS direct
OPTIONAL MATCH (g)-[:USES]->(s:Software)-[:USES]->(t2:Technique)
WITH g, direct, collect(DISTINCT t2.id) AS via_software, collect(DISTINCT s.id) AS software
RETURN g.id AS group, g.name AS name, direct, via_software, software
ORDER BY group
"""


def parent(technique_id):
    """T1566.004 -> T1566 (techniques that are not sub-techniques are their own parent)."""
    return technique_id.split(".")[0]


def techniques(driver, *, database):
    """Every ATT&CK technique for the picker: id, name (with parent for sub-techniques), tactics (matrix order)."""
    t = run(driver, database, TECHNIQUES_Q)
    t["label"] = t.apply(lambda r: f"{r['technique']}  {r['parent_name']}: {r['name']}" if r["is_sub"]
                         else f"{r['technique']}  {r['name']}", axis=1)
    t["tactics"] = t["tactics"].map(lambda ts: sorted(ts or [], key=TACTIC_ORDER.index))
    return t.set_index("technique")


def group_techniques(driver, *, database):
    """Per ATT&CK group: the techniques it uses, directly or through its software."""
    g = run(driver, database, GROUP_TECHNIQUES_Q)
    g["techniques"] = g.apply(lambda r: sorted(set(r["direct"]) | set(r["via_software"])), axis=1)
    return g.set_index("group")


def match_groups(observed, groups, profile_software=None, min_size=MIN_GROUP_TECHNIQUES, rank_by="matched"):
    """Rank groups against the observed techniques (technique level; see module docstring).

    rank_by  "matched" (default: matched, then Jaccard) or "jaccard" (Jaccard, then matched)

    observed          technique IDs the analyst picked
    groups            group_techniques(...)
    profile_software  {software id: name} of our profile strains, to say which ransomware a group is known to deploy
    """
    obs = {parent(t) for t in observed}
    rows = []
    for gid, g in groups.iterrows():
        mine = {parent(t) for t in g["techniques"]}
        if len(mine) < min_size or not obs:
            continue
        shared = obs & mine
        rows.append({"group": gid, "name": g["name"], "jaccard": len(shared) / len(obs | mine),
                     "matched": len(shared), "observed": len(obs), "group_techniques": len(mine),
                     "matched_ids": sorted(shared),
                     "deploys": [profile_software[s] for s in g["software"] if s in (profile_software or {})]})
    cols = ["group", "name", "jaccard", "matched", "observed", "group_techniques", "matched_ids", "deploys"]
    order = ["matched", "jaccard"] if rank_by == "matched" else ["jaccard", "matched"]
    return (pd.DataFrame(rows, columns=cols).sort_values(order + ["name"], ascending=[False, False, True])
              .reset_index(drop=True))


def stage_reached(observed, info):
    """The furthest tactic (matrix order) among the observed techniques, ignoring Impact; None if nothing observed."""
    idx = [TACTIC_ORDER.index(ta) for t in observed if t in info.index
           for ta in info.at[t, "tactics"] if ta not in NOT_A_STAGE]
    return TACTIC_ORDER[max(idx)] if idx else None


def next_steps(observed, top, groups, info, stage):
    """Techniques the top groups use that were not observed and sit in a tactic after `stage`.

    One row per technique: the first tactic after the stage it belongs to, and which of the top groups use it.
    Sorted by that tactic (matrix order), then by how many of the top groups use it.
    """
    seen_parents = {parent(t) for t in observed}
    after = TACTIC_ORDER.index(stage) if stage else -1
    rows = {}
    for gid in top["group"]:
        for t in groups.at[gid, "techniques"]:
            if t in observed or parent(t) in seen_parents or t not in info.index:
                continue
            later = [ta for ta in info.at[t, "tactics"] if TACTIC_ORDER.index(ta) > after]
            if not later:
                continue
            r = rows.setdefault(t, {"technique": t, "name": info.at[t, "label"].split("  ", 1)[1],
                                    "tactic": later[0], "used_by": []})
            r["used_by"].append(groups.at[gid, "name"])
    df = pd.DataFrame(rows.values(), columns=["technique", "name", "tactic", "used_by"])
    df["n_groups"] = df["used_by"].map(len)
    df["stage"] = df["tactic"].map(TACTIC_NAMES)
    df["_order"] = df["tactic"].map(TACTIC_ORDER.index)
    return (df.sort_values(["_order", "n_groups", "technique"], ascending=[True, False, True])
              .drop(columns="_order").reset_index(drop=True))


def step_coverage(steps, pairs):
    """Adds to each next step: on how many of our systems it can run, and on how many no implemented control covers it."""
    by = pairs.groupby("technique")["strict"].agg(can_run_on="count", covered_on="sum") if not pairs.empty else None
    out = steps.copy()
    out["can_run_on"] = out["technique"].map(by["can_run_on"]).fillna(0).astype(int) if by is not None else 0
    out["uncovered_on"] = out["can_run_on"] - (out["technique"].map(by["covered_on"]).fillna(0).astype(int)
                                               if by is not None else 0)
    return out


def at_risk(steps, pairs, system_table, reach):
    """Per system: next steps that can run there, those with no implemented control, and the services behind it.

    steps   next_steps(...) (only the rows to consider)
    pairs   hospital.technique_pairs(driver, steps techniques, database=database)
    reach   hospital.service_reach(driver, database=database): services and the systems they need directly or via dependencies
    """
    cols = ["name", "can_run", "uncovered", "uncovered_steps", "services", "max_criticality"]
    if steps.empty or pairs.empty:
        return pd.DataFrame(columns=cols)
    names = steps.set_index("technique")["name"]
    p = pairs[pairs["technique"].isin(names.index)]
    by = p.groupby("system").agg(can_run=("technique", "nunique"),
                                 uncovered=("strict", lambda s: int((~s).sum())))
    order = {t: i for i, t in enumerate(steps["technique"])}   # list a system's steps in stage order
    by["uncovered_steps"] = p[~p["strict"]].groupby("system")["technique"].apply(
        lambda ts: [names[t] for t in sorted(ts, key=order.get)])
    needs = [(sys, svc["service"], svc["criticality"]) for _, svc in reach.iterrows()
             for sys in set(svc["direct"]) | set(svc["via_dependencies"])]
    needs = pd.DataFrame(needs, columns=["system", "service", "criticality"])
    by["services"] = needs.sort_values(["criticality", "service"], ascending=[False, True]).groupby("system")[
        "service"].apply(list)
    by["max_criticality"] = needs.groupby("system")["criticality"].max()
    by = system_table.set_index("system")[["name"]].join(by, how="inner")
    by["uncovered_steps"] = by["uncovered_steps"].map(lambda x: x if isinstance(x, list) else [])
    by["services"] = by["services"].map(lambda x: x if isinstance(x, list) else [])
    by["max_criticality"] = by["max_criticality"].fillna(0).astype(int)
    return by[cols].sort_values(["uncovered", "max_criticality", "can_run"], ascending=False)


# ------------------------------------------------------------------ first actions
CONTROL_STATUS_Q = """
MATCH (c:Control)
RETURN c.id AS control, c.name AS name, c.status AS status,
       [(c)-[:PROTECTS]->(s:System) | s.id] AS in_place_on, [(c)-[:GAP_ON]->(s:System) | s.id] AS gap_on
"""


def control_status(driver, *, database):
    return run(driver, database, CONTROL_STATUS_Q).set_index("control")


# Each rule: when it applies (observed technique IDs or parents, observed or next-step tactics), the action,
# and the controls whose state we report next to it. Order = the order shown.
FIRST_ACTION_RULES = [
    {"when_observed": {"T1219", "T1566", "T1667", "T1204"},
     "action": "Contain the entry point: end the remote-access session, take the affected workstation off the "
               "network (keep it powered on for forensics), and find every user who got the same calls or emails.",
     "controls": ["C17", "C22"]},
    {"when_observed_tactics": {"credential-access"},
     "action": "Assume the dumped accounts are lost: reset passwords and sign out sessions for every account used on "
               "the affected machine, admin accounts first; if a domain admin was exposed, plan a KRBTGT reset.",
     "controls": ["C03", "C10"], "systems": ["SYS-AD"]},
    {"when_next_tactics": {"lateral-movement"},
     "action": "Slow the spread: block workstation-to-workstation SMB/RDP and remote admin tools at the firewall, "
               "and watch the systems listed under At risk.",
     "controls": ["C19a", "C17"]},
    {"when_next_techniques": {"T1486", "T1490"},
     "action": "Protect recovery: confirm the offsite backup copy is current and disconnected, and test a restore "
               "of the most critical system at risk before anything is encrypted.",
     "controls": ["C08"], "systems": ["SYS-BACKUP"]},
    {"when_next_tactics": {"exfiltration"},
     "action": "Watch for data leaving: look for large uploads to cloud storage or unknown hosts (Rclone, WinSCP, "
               "FileZilla in Black Basta reporting).",
     "controls": ["C20"]},
    {"when_next_tactics": {"impact"},
     "action": "Prepare clinical downtime: tell the leads of the critical services at risk to get downtime "
               "procedures (paper orders, manual dispensing) ready, and start the incident response plan.",
     "controls": ["C07", "C21"]},
]
STATUS_WORDS = {"implemented": "in place", "partial": "partly in place", "missing": "NOT in place"}


def first_actions(observed, info, steps, risk, controls, system_names, max_listed=4):
    """The rules that apply, each with the state of the related controls (and where among the at-risk systems
    a partial control is not in place)."""
    obs = set(observed) | {parent(t) for t in observed}
    obs_tactics = {ta for t in observed if t in info.index for ta in info.at[t, "tactics"]}
    next_tactics, next_ids = set(steps["tactic"]), set(steps["technique"]) | {parent(t) for t in steps["technique"]}
    out = []
    for rule in FIRST_ACTION_RULES:
        fires = (obs & rule.get("when_observed", set()) or obs_tactics & rule.get("when_observed_tactics", set())
                 or next_tactics & rule.get("when_next_tactics", set())
                 or next_ids & rule.get("when_next_techniques", set()))
        if not fires:
            continue
        notes = []
        for cid in rule["controls"]:
            c = controls.loc[cid]
            note = f"{cid} {c['name']}: **{STATUS_WORDS[c['status']]}**"
            gaps = [system_names[s] for s in c["gap_on"] if s in risk.index]
            if gaps and c["status"] != "missing":
                listed = ", ".join(gaps[:max_listed]) + (f" and {len(gaps) - max_listed} more" if len(gaps) > max_listed
                                                         else "")
                note += f", but not on {listed}"
            notes.append(note)
        out.append({"action": rule["action"], "controls": notes})
    return out
