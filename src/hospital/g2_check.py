"""Gate G2 (chapter parity): Willowmere's animations end on the same picture as the S6 screenshots.

Compares each animation's final frame (outputs/story_final/*_end*.png, from S6) with a fresh capture
(story/capture.py ... all hospital -> outputs/story_screens/final_willowmere/). Pixel difference per picture:
share of pixels whose colour differs by more than 24 (of 255) in any channel. Pass mark: under 0.5% for every picture.
Whole-page screenshots are not compared: the pages gained the hospital switcher and new sentences on purpose.

Run:  ~/capstone-venv/bin/python src/hospital/g2_check.py
"""
import sys
from pathlib import Path

import numpy as np
from PIL import Image

PROJECT = Path(__file__).resolve().parents[2]
S6, NEW = PROJECT / "outputs" / "story_final", PROJECT / "outputs" / "story_screens" / "final_willowmere"
PAIRS = {"01_ch1_end": "ch1_end", "02_ch3_end": "ch3_end", "02b_ch3_already_inside_end": "ch3_already_inside_end",
         "03_ch6_end": "ch6_end", "03_ch6_end2": "ch6_end2", "04_ch7_all_on_end": "ch7_all_on_end", "05_ch8_end": "ch8_end",
         "extra_1_ch2_end": "ch2_end", "extra_2_ch4_end": "ch4_end", "extra_3_ch5_end": "ch5_end",
         "extra_4_ch7_end": "ch7_end"}
LIMIT = 0.5


def diff_pct(a, b):
    a, b = np.asarray(Image.open(a).convert("RGB"), int), np.asarray(Image.open(b).convert("RGB"), int)
    if a.shape != b.shape:
        return None
    return float(100 * (np.abs(a - b).max(axis=2) > 24).mean())


ok = True
for old, new in PAIRS.items():
    d = diff_pct(S6 / f"{old}.png", NEW / f"{new}.png")
    good = d is not None and d < LIMIT
    ok &= good
    print(f"{'OK ' if good else 'BAD'} {new:28} " + ("different size" if d is None else f"{d:.3f}% of pixels differ"))
print("G2 picture parity: PASS" if ok else "G2 picture parity: FAIL")
sys.exit(0 if ok else 1)
