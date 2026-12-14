"""Compile a hospital profile (profiles/<slug>/profile.yaml) and the shared library (data/library/) into the same
CSVs a hand-built hospital has (docs/MULTI_HOSPITAL_PLAN.md 3.3, 3.4).

    ~/capstone-venv/bin/python src/hospital/compile_profile.py profiles/juniper
    ~/capstone-venv/bin/python src/hospital/compile_profile.py profiles/willowmere --rules-only --out /tmp/x   # gate G1b

Output: profiles/<slug>/compiled/ (or --out): the CSVs the loaders read, budget.json, and compile_report.md,
which lists every rule that fired, every assumption, override, unmatched product and unknown answer.

How the pieces are made (all plain lookups, no guessing):
- systems: one per entry under `systems:` (type = the key), plus the VPN when the firewall is also the VPN, an
  internet-line system when there is only one line, and one system per outside party that can connect in.
- departments and which systems they need: data/library/departments.csv and system_departments.csv.
- dependencies: the rules in data/library/dependency_rules.csv (then the profile's overrides, unless --rules-only).
- products: the profile's product keys, plus Windows Server under on-site products that run on it.
- defenses: where each applies comes from data/library/controls.csv (`applies_to`, by system type); the profile's
  answer (yes / no / partly / unknown) decides PROTECTS or GAP_ON per system (plan D3).
- costs: data/library/control_costs.csv, quantities scaled by the hospital's size (beds or servers).
- KEV matching rules and route overrides: the library rows for the vendors whose products the hospital runs.

Provenance (plan D5): every row carries derived_by (rule:<id>, library, answer, override, default), source_type =
the weakest of its inputs (simulated < assumed < real), and source_ref naming the rule and the profile.
"""
import argparse
import json
import shutil
import sys
from collections import defaultdict
from pathlib import Path

import pandas as pd
import yaml

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import costs as cost_data  # noqa: E402
from queries import planner as pl  # noqa: E402

LIB = PROJECT / "data" / "library"
SHARED = PROJECT / "data" / "hospital"        # requirement tables (HHS, HICP, NIST) are the same for every hospital
SHARED_FILES = ["hhs_cpg_goals.csv", "hhs_cpg_hicp.csv", "hhs_cpg_nist.csv", "hicp_practices.csv"]
RANK = {"simulated": 0, "assumed": 1, "real": 2}
HOSTING = {"on_prem": "on-premises", "hybrid": "on-premises + SaaS", "vendor_hosted": "vendor-hosted",
           "saas": "SaaS", "third_party_saas": "third-party SaaS"}
ON_SITE = {"on_prem", "hybrid"}
HOSTED = {"vendor_hosted", "saas", "third_party_saas"}
TYPE_NAMES = {"ehr": "EHR", "identity": "sign-in system", "internet": "internet line", "servers": "virtual servers",
              "firewall": "firewall"}
VERIFY_HOURS = 4    # plan D3: a "verify first" action costs no cash and about half a day of own staff time
MAX_OVERRIDES = 10  # plan G1b


def weakest(*types):
    return min((t for t in types if t), key=RANK.get)


def lib(name):
    return pd.read_csv(LIB / name, dtype=str).fillna("")


def as_list(x):
    return [] if x is None else list(x) if isinstance(x, (list, tuple)) else [x]


def answer_word(a):
    """YAML 1.1 reads yes/no as booleans; accept both spellings."""
    return {True: "yes", False: "no"}.get(a, str(a).lower())


class Compiler:
    def __init__(self, profile_dir, rules_only=False):
        self.dir = Path(profile_dir)
        self.p = yaml.safe_load(open(self.dir / "profile.yaml"))
        self.rules_only = rules_only
        self.h = self.p["hospital"]
        self.ref = f"profiles/{self.h['slug']}/profile.yaml"
        self.report = defaultdict(list)   # section -> lines
        self.types = lib("system_types.csv").set_index("type")
        self.products = lib("products.csv").set_index("key")

    def note(self, section, line):
        self.report[section].append(line)

    # ------------------------------------------------------------ systems
    def build_systems(self):
        specs = dict(self.p["systems"])
        unknown_types = set(specs) - set(self.types.index)
        assert not unknown_types, f"system types not in the library: {unknown_types}"
        allowed = {"product", "hosting", "name", "part_of", "mode", "also_vpn", "offsite", "immutable"}
        for t, spec in specs.items():   # catches YAML slips such as an unquoted comma splitting a name
            bad = set(spec or {}) - allowed
            assert not bad, f"systems.{t}: unknown keys {sorted(bad)} (quote names that contain commas)"
            assert (spec or {}).get("hosting", "on_prem") in HOSTING, f"systems.{t}: unknown hosting {spec.get('hosting')!r}"
        if specs.get("firewall", {}).get("also_vpn"):
            specs.setdefault("remote_access", {"product": specs["firewall"]["product"], "_why": "firewall also_vpn"})
        lines = int(self.p.get("internet", {}).get("lines", 2))
        if lines == 1:
            specs["internet"] = {"_why": "one internet line"}
        else:
            self.note("Assumptions", f"{lines} internet lines: no internet-line system is created (no single point of failure).")
        rows, self.sys_type, self.sys_hosting, self.sys_products = [], {}, {}, defaultdict(list)
        for t, spec in specs.items():
            spec = spec or {}
            lt = self.types.loc[t]
            sid = lt["system_id"]
            hosting = spec.get("hosting") or (specs.get(spec["part_of"], {}).get("hosting") if spec.get("part_of") else None)
            if t == "identity" and spec.get("mode") == "hybrid":
                hosting = "hybrid"
            hosting = hosting or "on_prem"
            self.sys_type[sid], self.sys_hosting[sid] = t, hosting
            keys = as_list(spec.get("product")) or (as_list(specs[spec["part_of"]].get("product")) if spec.get("part_of") else [])
            for k in keys:
                self.add_product(sid, k, hosting)
            derived = "answer" if t in self.p["systems"] else f"rule:{spec['_why']}"
            rows.append({"system_id": sid, "name": spec.get("name") or lt["default_name"], "hosting": HOSTING[hosting],
                         "internet_facing": lt["internet_facing"], "description": lt["description"],
                         "system_type": t, "vendor_runs": "true" if hosting in HOSTED else "false",
                         "derived_by": derived, "source_type": "assumed",
                         "source_ref": f"{self.ref}; data/library/system_types.csv"})
        # outside parties that can connect in (one system each)
        parties = lib("outside_parties.csv").set_index("party")
        self.connects = []
        for oa in self.p.get("outside_access") or []:
            party = parties.loc[oa["party"]]
            tool = self.products.loc[oa["tool"]]
            sid = f"SYS-OA-{oa['party'].upper().replace('_', '')}"
            mfa = answer_word(oa.get("mfa", "unknown"))
            self.sys_type[sid], self.sys_hosting[sid] = "outside_access", "third_party_saas"
            self.add_product(sid, oa["tool"], "third_party_saas")
            rows.append({"system_id": sid, "name": f"Outside access: {party['party_name']} ({tool['short_name']})",
                         "hosting": "outside party", "internet_facing": "true",
                         "description": f"{party['justification']}; connects in with {tool['name']}; MFA: {mfa}",
                         "system_type": "outside_access", "vendor_runs": "false", "party": oa["party"],
                         "mfa": mfa, "management_tool": str(bool(oa.get("management_tool"))).lower(),
                         "derived_by": "answer", "source_type": "assumed",
                         "source_ref": f"{self.ref} (outside_access); data/library/outside_parties.csv"})
            for target in party["reaches"].split(";"):
                tid = self.types.loc[target, "system_id"]
                if tid in {r["system_id"] for r in rows} or target in specs:
                    self.connects.append({"system_id": sid, "target_system_id": tid,
                                          "justification": party["justification"], "derived_by": "library",
                                          "source_type": "assumed", "source_ref": "data/library/outside_parties.csv"})
            if mfa != "yes":
                self.note("Outside access without MFA", f"{party['party_name']} ({tool['short_name']}): MFA {mfa}")
            if oa.get("management_tool"):
                self.note("Assumptions", f"{party['party_name']} manages all its clients from one tool ({tool['short_name']}): "
                          "if that tool is breached, every hospital it serves is reachable at once.")
        self.systems = pd.DataFrame(rows)
        self.by_type = {t: s for s, t in self.sys_type.items() if t != "outside_access"}

    def add_product(self, sid, key, hosting):
        assert key in self.products.index, f"product {key!r} is not in data/library/products.csv"
        prod = self.products.loc[key]
        self.sys_products[sid].append(prod["product_id"])
        if prod["needs_os"] and hosting in ON_SITE:
            self.sys_products[sid].append(self.products.loc[prod["needs_os"], "product_id"])

    # ------------------------------------------------------------ departments
    def build_departments(self):
        deps = lib("departments.csv").set_index("dept")
        missing = set(self.p["departments"]) - set(deps.index)
        assert not missing, f"departments not in the library: {missing}"
        d = deps.loc[self.p["departments"]].reset_index()
        self.services = d[["service_id", "name", "criticality", "criticality_source_type", "evidence", "source_type", "source_ref"]]
        self.dept_sid = dict(zip(d["dept"], d["service_id"]))
        sd = lib("system_departments.csv")
        rows = []
        for r in sd.itertuples():
            if r.type in self.by_type and r.dept in self.dept_sid:
                rows.append({"system_id": self.by_type[r.type], "service_id": self.dept_sid[r.dept], "evidence": r.evidence,
                             "evidence_type": r.evidence_type, "derived_by": "library", "source_type": weakest(r.source_type, "assumed"),
                             "source_ref": f"data/library/system_departments.csv; {self.ref}"})
        self.system_services = pd.DataFrame(rows)

    # ------------------------------------------------------------ dependencies
    def select(self, selector):
        """Systems a rule starts from."""
        kind, _, value = selector.partition(":")
        sids = list(self.sys_type)
        if kind == "all":
            return sids
        if kind == "hosted":
            return [s for s in sids if self.sys_hosting[s] in HOSTED and self.sys_type[s] != "outside_access"]
        if kind == "type":
            return [s for s in sids if self.sys_type[s] == value]
        if kind == "tag":
            return [s for s in sids if self.sys_type[s] in self.types.index
                    and value in self.types.loc[self.sys_type[s], "tags"].split(";")]
        raise ValueError(f"unknown selector {selector!r}")

    def build_dependencies(self):
        rules = lib("dependency_rules.csv")
        lines = int(self.p.get("internet", {}).get("lines", 2))
        edges = {}
        for r in rules.itertuples():
            to = self.by_type.get(r.to)
            if to is None:
                continue
            fired = 0
            for s in self.select(r._2):   # column "from"
                if s == to or (r.to == "firewall" and self.sys_type[s] == "internet"):
                    continue
                if r.condition == "from_on_site" and self.sys_hosting[s] not in ON_SITE:
                    continue
                if r.condition == "single_internet_line" and lines != 1:
                    continue
                if (s, to) in edges:
                    continue
                edges[(s, to)] = {"system_id": s, "depends_on_system_id": to,
                                  "justification": r.justification.format(to_name=TYPE_NAMES.get(r.to, r.to)),
                                  "derived_by": f"rule:{r.rule_id}", "source_type": r.source_type,
                                  "source_ref": f"{r.source_ref}; {self.ref}"}
                fired += 1
            self.note("Dependency rules that fired", f"{r.rule_id} ({r._2} -> {r.to}, {r.condition}): {fired} edges")
        ov = self.p.get("overrides") or {}
        n_over = len(ov.get("dependencies_add") or []) + len(ov.get("dependencies_remove") or [])
        assert n_over <= MAX_OVERRIDES, f"{n_over} overrides; the cap is {MAX_OVERRIDES}"
        if self.rules_only:
            if n_over:
                self.note("Overrides", f"{n_over} overrides NOT applied (--rules-only)")
        else:
            for o in ov.get("dependencies_add") or []:
                assert o.get("reason"), f"override without a reason: {o}"
                s, t = self.by_type[o["from"]], self.by_type[o["to"]]
                edges[(s, t)] = {"system_id": s, "depends_on_system_id": t, "justification": o["reason"],
                                 "derived_by": "override", "source_type": "assumed", "source_ref": f"{self.ref} (overrides)"}
                self.note("Overrides", f"added {s} -> {t}: {o['reason']}")
            for o in ov.get("dependencies_remove") or []:
                assert o.get("reason"), f"override without a reason: {o}"
                key = (self.by_type[o["from"]], self.by_type[o["to"]])
                assert key in edges, f"override removes an edge no rule created: {key}"
                del edges[key]
                self.note("Overrides", f"removed {key[0]} -> {key[1]}: {o['reason']}")
        self.dependencies = pd.DataFrame(edges.values())

    # ------------------------------------------------------------ products and vendors
    def build_products(self):
        used = {p for ps in self.sys_products.values() for p in ps}
        prod = self.products.reset_index()
        prod = prod[prod["product_id"].isin(used)]
        self.products_out = prod[["product_id", "name", "vendor_id", "platforms", "rationale", "source_type", "source_ref"]]
        self.vendors = (prod[["vendor_id", "vendor_name"]].drop_duplicates()
                        .rename(columns={"vendor_name": "name"}))
        # a named vendor is a real company; a generic placeholder ("Cloud PACS vendor (generic)") is assumed
        generic = self.vendors["name"].str.contains("generic", case=False)
        self.vendors["source_type"] = generic.map({True: "assumed", False: "real"})
        self.vendors["source_ref"] = generic.map({True: "placeholder vendor (no product named)", False: "vendor name"})
        self.system_products = pd.DataFrame(
            [{"system_id": s, "product_id": p, "derived_by": "answer" if i == 0 else "library (needs_os)",
              "source_type": "assumed", "source_ref": self.ref}
             for s, ps in self.sys_products.items() for i, p in enumerate(dict.fromkeys(ps))])
        for r in prod.itertuples():
            if not r.review_status.startswith("reviewed"):
                self.note("Products not reviewed yet", f"{r.product_id} {r.name}: {r.review_status}")

    def build_kev_rules(self):
        used = set(self.products_out["product_id"])
        vendors = set(self.products.reset_index().set_index("product_id").loc[sorted(used), "vendor_name"])
        rules = lib("product_kev_rules.csv")
        # KEV vendor names per library product (from its match rules), to know which KEV vendors we must review
        kev_vendors = set(rules.loc[rules["product_id"].isin(used), "kev_vendorProject"])
        out = []
        for r in rules.to_dict("records"):
            req = r.pop("requires_product")
            if req.startswith("!") and req[1:] in used or (req and not req.startswith("!") and req not in used):
                continue
            if r["kev_vendorProject"] not in kev_vendors:
                continue
            if r["scenario"] == "palo_alto_variant" and "P-FGT" not in used:
                continue
            if r["scenario"] == "office_variant" and "P-M365" not in used:
                continue
            if r["decision"] == "match" and r["scenario"] == "base" and r["product_id"] not in used:
                r.update(product_id="", decision="exclude",
                         reason=f"Product we do not run (not in this hospital's profile): {r['reason']}")
            out.append(r)
        self.kev_rules = pd.DataFrame(out)
        unrev = self.kev_rules[~self.kev_rules["review_status"].str.startswith("reviewed")]
        for r in unrev.itertuples():
            self.note("KEV matching rules not reviewed yet",
                      f"{r.kev_vendorProject} / {r.kev_product} -> {r.decision} {r.product_id}: {r.reason}")
        no_kev = sorted(set(self.products_out.loc[~self.products_out["product_id"].isin(
            set(self.kev_rules.loc[self.kev_rules["decision"] == "match", "product_id"])), "name"]))
        for n in no_kev:
            self.note("Products with no KEV matching rule (not matched yet)", n)
        ov = lib("kev_route_overrides.csv")
        ov = ov[ov["product_id"].isin(used)]
        for r in ov.itertuples():
            if not r.review_status.startswith("reviewed"):
                self.note("KEV matching rules not reviewed yet", f"route override {r.cve} ({r.product_id}): {r.route}")
        self.route_overrides = ov[["cve", "route", "route_source", "route_technique", "reason"]].fillna("")
        del vendors

    # ------------------------------------------------------------ defenses
    def build_controls(self):
        ctl = lib("controls.csv")
        answers = self.p.get("defenses") or {}
        missing = set(ctl["control_id"]) - set(answers)
        assert not missing, f"no answer for defenses {sorted(missing)} (use 'unknown' if not known)"
        rows = []
        for r in ctl.to_dict("records"):
            a = answers[r["control_id"]]
            a = a if isinstance(a, dict) else {"answer": a}
            word = answer_word(a["answer"])
            applies = set(r["applies_to"].split(";"))
            systems = [s for s, t in self.sys_type.items() if t in applies]
            per = {}
            for s in systems:
                t = self.sys_type[s]
                if r["control_id"] == "C03" and t == "outside_access":
                    per[s] = self.systems.set_index("system_id").at[s, "mfa"]          # the party's MFA answer
                elif word == "partly" and "per_system" in a:
                    per[s] = answer_word(a["per_system"].get(t, a.get("others", "no")))
                elif word == "partly" and "gaps" in a:
                    per[s] = "no" if t in a["gaps"] else "yes"
                elif word == "partly" and "in_place" in a:
                    per[s] = "yes" if t in a["in_place"] else "no"
                elif word == "partly":
                    raise ValueError(f"{r['control_id']}: 'partly' needs gaps, in_place or per_system")
                else:
                    per[s] = word
            vals = set(per.values())
            status = ("implemented" if vals == {"yes"} else "missing" if vals == {"no"} else "unknown" if vals == {"unknown"}
                      else "partial" if "yes" in vals else "missing")
            if not systems:
                status = {"yes": "implemented", "no": "missing", "unknown": "unknown"}.get(word, "missing")
                self.note("Defenses with no system in scope", f"{r['control_id']} {r['name']}")
            unknown = [s for s, v in per.items() if v == "unknown"]
            if unknown:
                self.note("Unknown answers", f"{r['control_id']} {r['name']}: unknown on {', '.join(unknown)} "
                          f"(counted as missing in the worst case, as in place in the best case; verify first)")
            rows.append({**{k: r[k] for k in ["control_id", "name", "hhs_goal_id", "hhs_goal", "goal_tier"]},
                         "status": status, "mitigation_ids": r["mitigation_ids"],
                         "mitigation_link_source_type": r["mitigation_link_source_type"],
                         "protects_system_ids": ";".join(s for s, v in per.items() if v == "yes"),
                         "gap_system_ids": ";".join(s for s, v in per.items() if v != "yes"),
                         "unknown_system_ids": ";".join(unknown),
                         "scope": r["scope"], "scope_rule": r["scope_rule"], "scope_added_system_ids": "",
                         "status_rationale": a.get("why", ""), "derived_by": "answer", "source_type": "assumed",
                         "source_ref": f"{self.ref} (defenses); data/library/controls.csv"})
        self.controls = pd.DataFrame(rows)

    def build_costs(self):
        cc = lib("control_costs.csv")
        base = json.load(open(LIB / "cost_base_sizes.json"))
        for r in cc.itertuples():
            if not r.size_driver:
                continue
            size = self.h.get(r.size_driver)
            assert size is not None, f"hospital.{r.size_driver} is needed to size {r.control_id}"
            f = max(float(r.min_scale or 0), float(size) / base[r.size_driver])
            if f != 1:
                for k in ("qty_low", "qty_likely", "qty_high"):
                    cc.at[r.Index, k] = f"{round(float(getattr(r, k)) * f, 2):g}"
                cc.at[r.Index, "reasoning"] = (f"{r.reasoning} [Scaled x{f:.2f} from Willowmere by {r.size_driver} "
                                               f"({size} vs {base[r.size_driver]}; at least {r.min_scale})]")
                self.note("Cost scaling", f"{r.control_id} {r.component[:60]}: x{f:.2f} by {r.size_driver}")
        self.control_costs = cc.drop(columns=["size_driver", "min_scale"])
        # the cost columns of controls.csv, as for Willowmere (cash one-time / annual, yearly staff hours)
        tmp = self.dir / ".costs_tmp.csv"
        self.control_costs.to_csv(tmp, index=False)
        table = cost_data.control_table(cost_data.components(tmp)).set_index("control_id")
        tmp.unlink()
        for case in cost_data.CASES:
            self.controls[f"cost_onetime_{case}"] = self.controls["control_id"].map(table[f"cash_onetime_{case}"])
            self.controls[f"cost_annual_{case}"] = self.controls["control_id"].map(table[f"cash_annual_{case}"])
        self.controls["staff_hours_per_year"] = self.controls["control_id"].map(table["hours_annual_likely"])
        self.controls["cost_confidence"] = self.controls["control_id"].map(table["confidence"])
        self.controls["cost_source_type"] = self.controls["control_id"].map(table["source_types"])
        self.controls["cost_source_ref"] = "control_costs.csv (components and sources); docs/COST_RESEARCH.md"

    def budget(self):
        b = self.p.get("budget") or {}
        rate = b.get("msp_rate")
        if rate in (None, "assumed"):
            rate = pl.CONTRACTOR_RATE["likely"] if b.get("msp_hours_per_year") else None
            if rate:
                self.note("Assumptions", f"Outside IT company's extra hours cost ${rate:.2f}/hour (GSA CALC+ median, "
                          "the planner's contractor rate), because the profile says msp_rate: assumed.")
        unknown = self.controls.loc[self.controls["status"] == "unknown", "control_id"].tolist()
        return {"cash_per_year": float(b.get("cash_per_year", 0)), "own_hours_per_year": float(b.get("own_hours_per_year", 0)),
                "msp_hours_per_year": float(b.get("msp_hours_per_year", 0)), "msp_rate": rate,
                "verify_first": unknown, "verify_hours_each": VERIFY_HOURS,
                "source_type": "assumed", "source_ref": f"{self.ref} (budget)"}

    # ------------------------------------------------------------ hospital row
    def hospital_row(self):
        h = self.h
        return pd.DataFrame([{
            "hospital_id": "H-1", "codename": h["codename"], "name": h["name"], "short_name": h.get("short", h["name"]),
            "state": h["state"], "hospital_type": {"critical_access": "Critical Access Hospitals",
                                                   "acute_care": "Acute Care Hospitals"}.get(h["type"], h["type"]),
            "ownership": h.get("ownership", ""), "emergency_services": h.get("emergency_services", "Yes"),
            "beds": h["beds"], "it_staff": h.get("it_staff", 0), "security_staff": h.get("security_staff", 0),
            "it_model": h.get("it_model", "in_house"), "fictional_line": h["fictional_line"],
            "real_fields": "", "assumed_fields": "state;hospital_type;ownership;emergency_services;beds;it_staff;security_staff",
            "cms_check": "done: no CMS facility has this name (data/external/cms/name_check.json)",
            "derived_by": "answer", "source_type": "assumed", "source_ref": self.ref}])

    # ------------------------------------------------------------ run
    def compile(self):
        assert self.h.get("fictional") is True, "profiles must describe fictional hospitals (fictional: true)"
        self.build_systems()
        self.build_departments()
        self.build_dependencies()
        self.build_products()
        self.build_kev_rules()
        self.build_controls()
        self.build_costs()
        return {
            "hospital.csv": self.hospital_row(), "services.csv": self.services, "systems.csv": self.systems,
            "system_services.csv": self.system_services, "dependencies.csv": self.dependencies,
            "vendors.csv": self.vendors, "products.csv": self.products_out, "system_products.csv": self.system_products,
            "controls.csv": self.controls, "control_costs.csv": self.control_costs,
            "kev_product_matching.csv": self.kev_rules.drop(columns="review_status"),
            "kev_route_overrides.csv": self.route_overrides, "connects_to.csv": pd.DataFrame(
                self.connects, columns=["system_id", "target_system_id", "justification", "derived_by", "source_type", "source_ref"]),
        }

    def health_lines(self, files):
        """Profile-level checks (the graph-level ones are in health_check.py)."""
        used_sys = set(files["system_services.csv"]["system_id"])
        dependents = set(files["dependencies.csv"]["depends_on_system_id"])
        for s in self.systems["system_id"]:
            if s not in used_sys and s not in dependents and self.sys_type[s] != "outside_access":
                self.note("Systems no department uses (directly or through others)", s)
        for d, sid in self.dept_sid.items():
            if sid not in set(files["system_services.csv"]["service_id"]):
                self.note("Departments with no system", f"{d} ({sid})")
        n = sum(1 for _ in self.p.get("defenses", {}).values()) + len(self.p["systems"]) + len(self.p.get("outside_access") or [])
        self.note("Share of assumed answers", f"all {n} answers are assumed (fictional hospital)")

    def write(self, out):
        out = Path(out)
        files = self.compile()
        self.health_lines(files)
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        for name, df in files.items():
            df.to_csv(out / name, index=False)
        for name in SHARED_FILES:
            shutil.copy(SHARED / name, out / name)
        json.dump(self.budget(), open(out / "budget.json", "w"), indent=2)
        json.dump({k: self.h[k] for k in ("name", "short", "slug", "fictional_line") if k in self.h},
                  open(out / "hospital.json", "w"), indent=2)
        lines = [f"# Compile report: {self.h['name']}", "",
                 f"Profile: `{self.ref}`. Library: `data/library/`. Mode: {'rules only (no overrides)' if self.rules_only else 'rules + overrides'}.",
                 "", "| File | Rows |", "|---|---|"] + [f"| {n} | {len(df)} |" for n, df in files.items()]
        for section in ["Dependency rules that fired", "Overrides", "Unknown answers", "Outside access without MFA",
                        "Products not reviewed yet", "KEV matching rules not reviewed yet",
                        "Products with no KEV matching rule (not matched yet)", "Cost scaling", "Assumptions",
                        "Systems no department uses (directly or through others)", "Departments with no system",
                        "Defenses with no system in scope", "Share of assumed answers"]:
            items = self.report.get(section) or ["none"]
            lines += ["", f"## {section}", ""] + [f"- {x}" for x in items]
        (out / "compile_report.md").write_text("\n".join(lines) + "\n")
        return files


def main():
    ap = argparse.ArgumentParser(description="Compile a hospital profile into the loaders' CSVs.")
    ap.add_argument("profile_dir", type=Path, help="profiles/<slug> (contains profile.yaml)")
    ap.add_argument("--out", type=Path, help="output folder (default <profile_dir>/compiled)")
    ap.add_argument("--rules-only", action="store_true", help="ignore the profile's overrides (gate G1b)")
    args = ap.parse_args()
    out = args.out or args.profile_dir / "compiled"
    files = Compiler(args.profile_dir, rules_only=args.rules_only).write(out)
    print(f"Compiled {args.profile_dir} -> {out}: " + ", ".join(f"{n} {len(df)}" for n, df in files.items()))
    print(f"Report: {out / 'compile_report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
