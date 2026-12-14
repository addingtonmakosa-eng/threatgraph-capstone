# Live demo script: the story app (about 4 minutes inside the 10-minute talk)

Five chapters of the story app, in this order: **1 → 3 → 6 → 7 → 8**. For each: **what to click**, **what to
say**, and **the one number to point at**. Chapters 2, 4 and 5 are there for questions (sidebar). All numbers
below were checked against the running app on Dec 6, 2026; if a number on screen differs, the data was
reloaded: say the number on screen.

The old click-path for the full analyst tool (`app/`) is in git history (tag `full-version-app`).

**Wording rules (say them this way):**
- Willowmere Community Hospital is **fictional**. Never name a real hospital, except the two case studies
  (Change Healthcare, Ascension).
- Say "groups **known to use** the ransomware from the Change Healthcare / Ascension attacks", never "the attackers".
- Say "**covered**", not "stopped": backups help you recover, logging helps you spot an attack, only some
  defenses help block it.
- The progress line is a **plan, not a measurement**. Costs are **ranges, not quotes**.
- No codes out loud unless asked (say "the Fortinet login flaw", not its CVE number).

## Before the talk (10 minutes ahead)

1. Start Neo4j Desktop and the `threatgraph` instance.
2. From the project folder, start the story app:
   ```bash
   ~/capstone-venv/bin/streamlit run story/Home.py
   ```
3. Open the address it prints in Chrome. Full screen; **browser zoom 110–125%** so the back row can read it.
4. **Warm the app:** click through all 8 chapters once with **Next →**. First visits take under 0.3 s each
   (chapter 5 about 2.5 s while it arranges the families); after that every chapter opens instantly.
5. In chapter 7, leave every switch **off** (if you played with them, reload the page).
   In the sidebar, **Hospital** must say **Willowmere Community Hospital**.
6. Go back to **chapter 1**. Close other tabs and notifications.
7. **No internet needed.** Only chapter 8's "Check for new warnings" button tries to go online. It is safe
   to press: offline it says "No internet connection right now" and everything keeps working.
8. **Backup:** `outputs/story_final/` has every picture and a short MP4 per animation, in demo order
   (`01_` … `05_`, then `extra_`). Keep the folder open in a second window. If the app fails, say "here is the
   same screen from this morning" and play the MP4s.

Every animation has a **↻ Replay** button (bottom right) if the room missed it.

## 1. Meet Willowmere, about 40 s

**Click:** nothing. The picture plays by itself: departments around the outside, lines drawing to the systems
each one needs, patient records in the middle.

**Say:** "This is Willowmere, a community hospital. It's fictional, but the threat data is real: MITRE's catalog
of hacker groups and the US government's warnings. Each department needs a few computer systems, and most need
the same one. That is exactly what ransomware goes after. It already happened: Change Healthcare in 2024, where
pharmacies couldn't fill prescriptions, and Ascension, where staff went back to paper for weeks."

**Point at:** the headline, **8 of 10 departments** can't work normally without the patient records system.

**Then:** in the sidebar, click **3. How an attack travels**.

## 2. How an attack travels, about 50 s

**Click:** nothing at first ("From the internet" is selected). Let the red pulse run.

**Say:** "Here is one real route through the graph. A Fortinet login flaw from the government's list, one
ransomware gangs have used, sits on the device that runs remote access. From there: the login system, patient
records, the Emergency Department. Every step is a real connection. Watch the green dots: on paper, four
login defenses cover this route. But this flaw skips logging in entirely, so they turn grey. Covered on paper,
not in reality."

**Point at:** the headline number, **4** login defenses on paper, none in reality.

**If time:** click **Already inside**: "Once an attacker is already inside, a Windows flaw takes the same route,
and no defense that is fully in place covers it."

**Then:** sidebar, **6. One weak point**.

## 3. One weak point, about 50 s

**Click:** nothing; the ripple plays. Scroll down a little for the recovery trap picture when it starts.

**Say:** "Almost every system signs in through one login system. If it goes down, the red spreads: 13 systems
stop, all 10 departments lose something. And it's a trap: the login system runs on the virtual servers, and the
virtual servers need the login system. You can't restore one without the other, and even the backups sign in
through it. Putting all the scores together, the most exposed department is the pharmacy, and both real attacks
hit medications."

**Point at:** the headline, **Pharmacy**: in the top 3 under **every one of 1,000** ways of weighing the risks.

**Then:** **Next →** (chapter 7).

## 4. What to fix first, about 50 s

**Click:** **Switch on all four, one by one**, and let it play (about 12 s).

**Say:** "These are the four defenses the budget planner picks first. As each switches on, the attack steps it
covers turn green and the bar fills: from 38.5% today to about 52%. Covered doesn't always mean blocked:
backups help you recover, logging helps you spot it. And look at the last column: browsing files, checking
system details. They look like normal work, and nothing planned covers them. Even with every planned defense
we reach only about 55%. The rest needs detection. And the real limit isn't money: with $250k and 1,000 staff
hours, the hours run out after spending only about $26k."

**Point at:** the headline, **about 55%** of attack steps covered, even with every planned defense.

**If asked "how covered are we?":** scroll to the three bars: on paper 69.5%, defenses we have 55.8%, where it
counts 38.5%.

**Then:** **Next →** (chapter 8).

## 5. Staying ahead, about 40 s

**Click:** nothing; the warning drops in and ripples.

**Say:** "Every month something new arrives. On November 20 the government listed a VMware login flaw. It's the
newest one touching Willowmere's software, it sits on the virtual servers, which have no patching process, and
the graph shows straight away where it reaches. We don't need a new analysis; the connections already exist.
Refreshing is one button, and the routine is three steps: refresh the data, see what's new and who it affects,
track progress on the fixes. The line here is a plan, not a measurement: only today's point is measured."

**Point at:** the headline, the new warning reaches **all 10** departments.

**Close:** "So the graph turns separate public data into answers a hospital can act on: what matters, where it
spreads, and what to fix first."

## 6. Optional: a second hospital, about 40 s (only if time allows, or for questions)
**Click:** sidebar → **Hospital** → *Juniper Ridge Community Hospital*, then chapter 6; then *More → Compare hospitals*.
**Say:** "Same threats, same queries, a different hospital: 25 beds, a hosted EHR, an outside IT company. Its weak
point isn't a login server: it's **one internet line**. Every hospital here is fictional." On the compare page:
"three of its four outside companies connect in without confirmed multi-factor login, a way in that needs no flaw."
**Number:** 16 systems, all 9 departments (internet line down).
Switch back to Willowmere before the next question. Backups: `outputs/story_videos/juniper_*.mp4`.
If asked how sure: Juniper's most exposed *system* holds under 70% of weightings, so we name its department
(Pharmacy, every weighting) instead; its plan is 0.23 points short of the exact best (*More → How we checked our work*).

## Timing

| Chapter | Seconds | The one number |
|---|---|---|
| 1 Meet Willowmere | 40 | 8 of 10 departments need patient records |
| 3 How an attack travels | 50 | 4 login defenses on paper, none in reality |
| 6 One weak point | 50 | Pharmacy: top 3 under all 1,000 weightings |
| 7 What to fix first | 50 | about 55% covered, even with every planned defense |
| 8 Staying ahead | 40 | the new warning reaches all 10 departments |
| **Total** | **about 4 min** | |

Short on time: skip the "Already inside" toggle and the recovery-trap sentence (saves about 20 s).

## Likely questions

- **Is the hospital real?** No. Willowmere is fictional, modeled on a typical New Jersey community hospital from
  national guidance. The threat data is real: MITRE ATT&CK v20.1, the government's list of actively exploited
  flaws (CISA KEV) and CISA ransomware advisories.
- **Where is the graph?** Every chapter has a closed "How the graph found this" section with the method in plain
  words and the Cypher or GDS call. Chapter 2 shows how the three sources are joined (7,920 joining connections).
- **Why does encrypting files rank #35?** (chapter 4) General PageRank rewards steps every hacker uses.
  Personalized PageRank, started from the ransomware that hits hospitals, puts it at #1.
- **How are the gang families found?** (chapter 5) Node Similarity (shared attack steps and tools, Jaccard),
  then Louvain communities: 4 families of 138 groups, the same as the graded notebook.
- **Why only 55%?** Many attack steps (discovery, like browsing files) can't be blocked, only detected.
  Every ATT&CK mitigation together would reach 76.2% where it counts.
- **Are the costs real prices?** Researched ranges (price lists, surveys, government rates), not quotes.
