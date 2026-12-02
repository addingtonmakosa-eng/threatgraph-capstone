"""Extract the 20 HHS HPH Cybersecurity Performance Goals from the saved HHS page.

Reads  data/external/hhs_cpg/cybersecurity-performance-goals.html (downloaded copy; see DOWNLOADED_AT.txt)
Writes data/hospital/hhs_cpg_goals.csv   one row per goal (ESS-01..10, ENH-01..10)
       data/hospital/hhs_cpg_hicp.csv    goal -> HICP practice name, sub-practice name and ID (e.g. 7.M.A)
       data/hospital/hhs_cpg_nist.csv    goal -> NIST 800-53 control (deduplicated)
       data/hospital/hicp_practices.csv  the 10 official HICP practices (from the HICP Technical Volume 2 PDF bookmarks)
and prints a data-quality report (duplicates and malformed NIST entries are reported, not hidden).

Nothing here is typed from memory: every value comes from the page's HTML.
"""
import csv
import re
import sys
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
PAGE = PROJECT / "data" / "external" / "hhs_cpg" / "cybersecurity-performance-goals.html"
OUT = PROJECT / "data" / "hospital"
SOURCE_URL = "https://hhscyber.hhs.gov/cybersecurity-performance-goals.html"
HICP_PDF = PROJECT / "data" / "external" / "hicp" / "tech-vol2-508.pdf"
HICP_URL = "https://hhscyber.hhs.gov/Documents/HICP/tech-vol2-508.pdf"
NIST_ID = re.compile(r"^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$")


class CPGParser(HTMLParser):
    """Collects text by section inside each `cpg-goal-<tier>-<n>` card."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.goals, self.goal, self.field, self.item = [], None, None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class", "") or ""
        m = re.match(r"cpg-goal-(essential|enhanced)-(\d+)$", a.get("id", "") or "")
        if m:
            self.goal = {"tier": m.group(1), "n": int(m.group(2)), "title": self._pending_title,
                         "descr": "", "hicp_practices": [], "hicp_sub": [], "nist_raw": "", "cisa": []}
            self.goals.append(self.goal)
        if tag == "h3" and "cpg-goal__title" in cls:
            self.field, self._pending_title = "title", ""
        elif tag == "p" and "cpg-goal__descr" in cls:
            self.field = "descr"
        elif tag == "p" and "cpg-goal__nist" in cls:
            self.field = "nist"
        elif tag == "h4" and "cpg-goal__subhead" in cls:
            self.field = "subhead"; self._subhead = ""
        elif tag == "li" and self.goal is not None and getattr(self, "_section", None):
            self._close_item(); self.item = ""
        elif tag == "a" and self.item is not None and getattr(self, "_section", None) == "HICP Sub-Practices":
            self.field = "subref"; self._ref = ""

    def handle_endtag(self, tag):
        if tag == "h3" and self.field == "title":
            self.field = None
        elif tag == "h4" and self.field == "subhead":
            self._section, self.field = self._subhead.strip(), None
        elif tag == "a" and self.field == "subref":
            self.item_ref, self.field = self._ref.strip(), None
        elif tag == "ul":
            self._close_item(); self._section = None
        elif tag in ("p", "div") and self.field in ("descr", "nist"):
            self.field = None

    def handle_data(self, data):
        if self.field == "title":
            self._pending_title += data
        elif self.field == "descr" and self.goal:
            self.goal["descr"] += data
        elif self.field == "nist" and self.goal:
            self.goal["nist_raw"] += data
        elif self.field == "subhead":
            self._subhead += data
        elif self.field == "subref":
            self._ref += data
        elif self.item is not None:
            self.item += data

    _pending_title, _section, item_ref = "", None, None

    def _close_item(self):
        if self.item is None or self.goal is None:
            self.item = None; return
        text = re.sub(r"\s+", " ", self.item).strip(" ()")
        if self._section == "HICP Practices":
            self.goal["hicp_practices"].append(text)
        elif self._section == "HICP Sub-Practices":
            self.goal["hicp_sub"].append((text, self.item_ref or ""))
        elif self._section == "CISA CPG IDs":
            self.goal["cisa"].append(text)
        self.item, self.item_ref = None, None


def goal_id(g, rank):
    """ESS-01..10 / ENH-01..10 by order within the tier (the page numbers enhanced goals 11-20)."""
    return f"{'ESS' if g['tier'] == 'essential' else 'ENH'}-{rank:02d}"


def hicp_practices():
    """The 10 official HICP practices, read from the bookmarks of the HICP Technical Volume 2 PDF."""
    from pypdf import PdfReader
    reader = PdfReader(HICP_PDF)
    found = []
    def walk(items):
        for it in items:
            if isinstance(it, list):
                walk(it)
            else:
                m = re.match(r"Cybersecurity Practice #(\d+): (.+)$", it.title.strip())
                if m:
                    found.append((int(m.group(1)), m.group(2).strip()))
    walk(reader.outline)
    return (reader.metadata or {}).get("/Title", ""), sorted(found)


def norm(name):
    """Normalise spelling differences on the HHS page ('&' vs 'and', 'Endpoint Protection' vs '... Systems')."""
    n = name.lower().replace("&", "and")
    n = re.sub(r"\bsystems?\b", "", n)
    return re.sub(r"\s+", " ", n).strip()


def main():
    p = CPGParser()
    p.feed(PAGE.read_text(encoding="utf-8", errors="replace"))
    goals = sorted(p.goals, key=lambda g: (g["tier"] != "essential", g["n"]))
    downloaded = (PAGE.parent / "DOWNLOADED_AT.txt").read_text().strip()

    pdf_title, practices = hicp_practices()
    assert [n for n, _ in practices] == list(range(1, 11)), f"expected HICP practices 1-10, got {practices}"
    canonical = {norm(name): (num, name) for num, name in practices}
    hicp_downloaded = (HICP_PDF.parent / "DOWNLOADED_AT.txt").read_text().strip()
    with open(OUT / "hicp_practices.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["hicp_id", "number", "name", "source_type", "source_ref"])
        for num, name in practices:
            w.writerow([f"HICP-{num:02d}", num, name, "real", f"{pdf_title} ({HICP_URL}, downloaded {hicp_downloaded})"])

    goal_rows, hicp_rows, nist_rows, report, merges, unmatched = [], [], [], [], set(), []
    rank = Counter()
    for g in goals:
        rank[g["tier"]] += 1
        gid = goal_id(g, rank[g["tier"]])
        title, descr = g["title"].strip(), re.sub(r"\s+", " ", g["descr"]).strip()
        goal_rows.append({"goal_id": gid, "tier": g["tier"], "title": title, "description": descr,
                          "cisa_cpg_ids": ";".join(g["cisa"]), "source_type": "real",
                          "source_ref": f"{SOURCE_URL} (saved copy downloaded {downloaded})"})
        for name in g["hicp_practices"]:
            match = canonical.get(norm(name))
            if match is None:
                unmatched.append((gid, name)); continue
            num, official = match
            if official != name:
                merges.add((name, official))
            hicp_rows.append({"goal_id": gid, "kind": "practice", "name": official, "page_name": name,
                              "hicp_id": f"HICP-{num:02d}", "sub_practice_id": ""})
        for name, ref in g["hicp_sub"]:
            num = int(ref.split(".")[0])
            hicp_rows.append({"goal_id": gid, "kind": "sub-practice", "name": name, "page_name": name,
                              "hicp_id": f"HICP-{num:02d}", "sub_practice_id": ref})

        # NIST list: split on commas AND whitespace (the page has entries like "SR-6 AC-1" with a missing comma)
        tokens = [t for t in re.split(r"[,\s]+", g["nist_raw"]) if t]
        raw_count = len([t for t in g["nist_raw"].split(",") if t.strip()])
        malformed = [t for t in tokens if not NIST_ID.match(t)]
        dups = sum(c - 1 for c in Counter(tokens).values() if c > 1)
        unique = sorted({t for t in tokens if NIST_ID.match(t)},
                        key=lambda c: (c[:2], int(re.search(r"-(\d+)", c).group(1))))
        missing_comma = len(tokens) - raw_count
        for c in unique:
            nist_rows.append({"goal_id": gid, "nist_control": c})
        report.append((gid, title, len(tokens), dups, missing_comma, malformed, len(unique),
                       len(g["hicp_practices"]), len(g["hicp_sub"])))

    for name, rows in [("hhs_cpg_goals.csv", goal_rows), ("hhs_cpg_hicp.csv", hicp_rows), ("hhs_cpg_nist.csv", nist_rows)]:
        with open(OUT / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

    print(f"Goals extracted: {len(goals)} "
          f"({sum(g['tier'] == 'essential' for g in goals)} essential, {sum(g['tier'] == 'enhanced' for g in goals)} enhanced)")
    print(f"{'goal':7} {'NIST listed':>11} {'dupes':>6} {'no comma':>9} {'unique':>7} {'HICP pr.':>9} {'HICP sub':>9}  title")
    for gid, title, listed, dups, nc, bad, uniq, hp, hs in report:
        print(f"{gid:7} {listed:11} {dups:6} {nc:9} {uniq:7} {hp:9} {hs:9}  {title[:60]}"
              + (f"\n        MALFORMED NIST entries (reported, not loaded): {bad}" if bad else ""))
    total_unique = len({r['nist_control'] for r in nist_rows})
    print(f"Distinct NIST controls across all goals: {total_unique}")
    print(f"\nHICP practices from the PDF bookmarks ({pdf_title}): {len(practices)}")
    used = {r["hicp_id"] for r in hicp_rows}
    for num, name in practices:
        print(f"  HICP-{num:02d} {name}" + ("" if f"HICP-{num:02d}" in used else "   <- referenced by NO HHS goal"))
    print("Spelling differences on the HHS page merged into the official name:")
    for page_name, official in sorted(merges):
        print(f"  '{page_name}' -> '{official}'")
    if unmatched:
        print(f"UNMATCHED HICP practice names (reported, not loaded): {unmatched}")
    return 0 if len(goals) == 20 and not unmatched else 1


if __name__ == "__main__":
    sys.exit(main())
