"""The hospital's healthcare threat profile: fixed ATT&CK IDs used across the notebook and app.

Wording rule: these are groups *known to deploy the ransomware used* in each incident,
not "the attackers". Public reporting has not tied either incident to these exact groups.
"""

# Case studies: the ransomware used in each incident, and the group(s) ATT&CK links to it.
CASE_STUDIES = {
    "Change Healthcare": {"date": "Feb 2024", "software": "S1068", "groups": ["G1015"]},  # BlackCat / Scattered Spider
    "Ascension": {"date": "May 2024", "software": "S1070", "groups": ["G1046"]},           # Black Basta / Storm-1811
}

# FBI IC3 2025: top ransomware variants against healthcare, plus the two case-study strains.
PROFILE_SOFTWARE = {
    "S1068": "BlackCat",
    "S1070": "Black Basta",
    "S1129": "Akira",
    "S1194": "Akira _v2",
    "S1242": "Qilin",
    "S1139": "INC Ransomware",
    "S1162": "Playcrypt",
    "S1212": "RansomHub",
    "S1199": "LockBit 2.0",
    "S1202": "LockBit 3.0",
    "S1244": "Medusa Ransomware",
}

# Every group that ATT&CK v20.1 links to the software above (notebook section 3 re-derives
# this list from the graph and checks it matches, so the two can't silently drift apart).
PROFILE_GROUPS = {
    "G1015": "Scattered Spider",
    "G1046": "Storm-1811",
    "G1024": "Akira",
    "G1036": "Moonstone Sleet",
    "G1050": "Water Galura",
    "G1032": "INC Ransom",
    "G1040": "Play",
    "G1051": "Medusa Group",
}

# Caveats the notebook states wherever these items appear in results.
NOTES = {
    "G1050": "thin data: only 3 techniques linked directly",
    "S1162": "thin data: only 3 techniques linked",
    "G1036": "North Korean-linked per ATT&CK (treated as state-backed), not a typical ransomware gang; linked to Qilin",
    "S1212": "no group linked in ATT&CK",
    "S1199": "no group linked in ATT&CK",
    "S1202": "no group linked in ATT&CK",
}

SOFTWARE_IDS = list(PROFILE_SOFTWARE)
GROUP_IDS = list(PROFILE_GROUPS)
SEED_IDS = SOFTWARE_IDS + GROUP_IDS  # starting points for Personalized PageRank
