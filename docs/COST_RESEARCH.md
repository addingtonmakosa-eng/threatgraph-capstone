# Cost research for missing and partial controls (step 4.2, for review)

*Researched Dec 5, 2026, through web search of public pages. Prices change; every figure is a range, never a quote. Nothing has been written to `controls.csv` or the graph yet. That waits for review.*

- **Data:** `data/hospital/control_costs.csv`, one row per cost component, each with its source.
- **Totals:** `src/hospital/cost_table.py` writes `data/hospital/reports/step4_2_cost_table.csv`.

## Size assumptions (used everywhere below)

| Item | Value | Basis |
|---|---|---|
| Staffed beds | 250 | hospital model (assumed) |
| IT staff / security staff | 12 / 1 | hospital model (assumed) |
| Employees | about 1,500 | assumed (about 6 per bed) |
| Computer users | about 1,200 | assumed (nearly all clinical staff use the EHR) |
| Admin accounts needing MFA | about 25 | assumed (12 IT staff with separate admin accounts + vendor/service admins) |
| Workstations | about 900 | assumed (already have EDR, so not priced) |
| Servers | about 100 VMs on about 8 hosts; **40 / 60 / 80** in the six systems with antivirus only | assumed |
| Connected medical devices | 2,500–3,750 | 10–15 per bed: [industry estimate](https://dhinsights.org/news/medical-device-insecurity-still-plagues-hospitals-in-2026) (vendor-sponsored) |
| Backup data for the locked copy | 40 / 80 / 120 TB | assumed (PACS images dominate) |
| Internet-facing addresses | about 16 static public IPv4 | assumed (so CISA scanning applies) |

## Staff time in dollars

| Work | BLS median pay (May 2024) | Loaded rate (÷ 0.701) |
|---|---|---|
| Security | Information Security Analysts: $124,910 / yr = **$60.05 / h** ([BLS OOH](https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm)) | **$85.66 / h** |
| IT | Network and Computer Systems Administrators: $96,800 / yr = **$46.54 / h** ([BLS OOH](https://www.bls.gov/ooh/computer-and-information-technology/network-and-computer-systems-administrators.htm)) | **$66.39 / h** |

- **Benefits loading:** wages are 70.1% of total private-industry compensation ([BLS ECEC, Dec 2025, released Mar 2026](https://www.bls.gov/news.release/archives/ecec_03202026.pdf)).
- **Caveat:** these are national medians, not hospital pay.
- **Treatment:** staff time is shown separately from cash. It is time our own people would spend, not money paid out.

## Cost table (low / likely / high)

Only the missing part of each partial control is priced. "First year" = one-time cash + yearly cash + staff time valued at the rates above.

| Control | Status | What is priced | One-time cash | Yearly cash | Staff hours, likely (one-time / yearly) | First year, all-in | Source types |
|---|---|---|---|---|---|---|---|
| C01 Vulnerability scanning and patching | partial | Scanning + patching on firewall/VPN, ESXi, phones, pharmacy only | $0 | $4.0k / $4.8k / $6.8k | 56 / 200 | $14.2k / **$22.1k** / $36.1k | government, price list |
| C03 MFA | partial | MFA on admin consoles only (AD privileged, vCenter, backup, firewall) | $0 | $0.9k / $1.8k / $2.7k | 60 / 16 | $4.1k / **$6.8k** / $11.5k | price list |
| C08 Backups with offsite copy | partial | Immutable (locked) copy + backup server off the domain | $0 | $3.8k / $7.7k / $11.5k | 60 / 32 | $7.6k / **$13.8k** / $22.4k | price list |
| C12 Asset inventory incl. medical devices | missing | Device-visibility platform + deployment | $0 | $25k / $39k / $75k | 200 / 150 | $38.3k / **$62.2k** / $112.8k | price list (likely); low/high assumed |
| C13 Third-party vulnerability disclosure | missing | Process + contract language | $2k / $5k / $10k | $0 | 80 / 80 | $8.9k / **$18.7k** / $30.6k | government (templates), assumed |
| C14 Third-party incident reporting | missing | Process + notification clauses | $1k / $3k / $8k | $0 | 60 / 40 | $5.3k / **$11.6k** / $23.4k | government (templates), assumed |
| C15 Penetration testing | missing | Yearly external + internal test | $0 | $0 / $22.5k / $40k | 0 / 40 | $2.1k / **$25.9k** / $46.9k | government (free option), published estimate |
| C16 Remediation of test findings | missing | Mostly staff time to fix findings | $0 | $0 / $5k / $20k | 0 / 280 | $10.0k / **$24.4k** / $53.4k | assumed |
| C17 EDR | partial | EDR on 40 / 60 / 80 servers only | $0 | $4.3k / $11.1k / $14.8k | 60 / 80 | $10.4k / **$21.9k** / $31.7k | price list |
| C19 Network segmentation | missing | Zone project (design, internal firewall rules, NAC, services) | $150k / $275k / $500k | $22.5k / $55k / $125k | 800 / 0 | $199k / **$383k** / $705k | published estimate (low trust) |
| C20 SIEM and monitoring | missing | Self-hosted Wazuh (low, likely) or managed SIEM (high) | $10k / $20k / $0 | $0 / $0 / $172.8k | 0 / 500 | $35.7k / **$62.8k** / $185.6k | price list, assumed |
| C21 Tabletop exercises | partial | Ransomware tabletops beyond the EHR | $0 | $0 / $0 / $15k | 0 / 160 | $4.6k / **$13.7k** / $40.7k | government, assumed |
| C22 Config baselines + application control | missing | Baselines + Windows app control | $0 | $0 / $0 / $10k | 400 / 160 | $18.6k / **$37.2k** / $65.8k | government (free benchmarks), assumed |
| **All 13** | | | | | | **$359k / $704k / $1.37M** | |

## Free or low-cost government options used

| Option | Used for | Applies? |
|---|---|---|
| [CISA Cyber Hygiene vulnerability scanning](https://www.cisa.gov/cyber-hygiene-services) (free) | C01 | Yes, for the internet-facing firewall/VPN. It only scans static public IPv4, so not the internal systems. |
| [CISA Risk and Vulnerability Assessment](https://www.cisa.gov/sites/default/files/publications/VM_Assessments_Fact_Sheet_RVA_508C.pdf) (free penetration test) | C15 (low case) | Possibly. Free, but waitlists have run to months, so not every year. |
| [CISA Tabletop Exercise Packages](https://www.cisa.gov/cisa-tabletop-exercises-packages) (healthcare package with a ransomware scenario) | C21 | Yes. Only our people's time remains. |
| [HHS 405(d) HICP](https://405d.hhs.gov) + [HSCC supply-chain templates](https://healthsectorcouncil.org/wp-content/uploads/2023/10/HIC-SCRiM_2023-2.pdf) | C13, C14 | Yes. Free process and contract templates; legal review still costs. |
| [CIS Benchmarks and CIS-CAT Lite](https://www.cisecurity.org/cis-benchmarks/cis-benchmarks-faq) (free for internal use) | C22 | Yes. CIS is a non-profit, not a government body. |
| [Wazuh](https://wazuh.com) (free open-source SIEM) | C20 | Yes, but it costs staff time (see the decision below). |
| Duo Free (≤ 10 users) | C03 | No: we need about 25 admin accounts. |

## Public price lists and estimates used

| Control | Source | Figure |
|---|---|---|
| C01 | [Tenable buy page](https://www.tenable.com/buy), [third-party listing of Tenable prices](https://dupple.com/pricing/tenable) | Nessus Professional $3,990–$4,790 / yr; Expert $6,790 |
| C03 | [Duo editions and pricing](https://duo.com/editions-and-pricing) | $3 / $6 / $9 per user per month |
| C08 | [Wasabi pricing](https://wasabi.com/pricing) | $7.99 / TB / month; Object Lock at no extra charge |
| C12 | [Armis Device Security Platform, AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-zhbfuevcbnjfw) | $3,250 / month minimum |
| C15 | [TCM Security](https://tcm-sec.com/how-much-does-a-penetration-test-cost/), [Accountable](https://www.accountablehq.com/post/how-much-does-penetration-testing-cost-in-healthcare-pricing-factors-and-hipaa-requirements) | Typical external $10k + internal $12.5k; mid-size healthcare from $40k (vendor-published) |
| C17 | [CrowdStrike pricing](https://www.crowdstrike.com/en-us/pricing/), [Huntress EDR pricing](https://www.huntress.com/pricing/edr) | Falcon Enterprise $184.99 / device / yr; Huntress Managed EDR $8.99 / endpoint / month |
| C19 | [aicybercheck](https://aicybercheck.com/knowledge/what_is_the_best_medical_device_network_segmentation_guide_for_hospitals_in_2026.php), [Hygiea](https://hygiea.tech/knowledge/what_does_medical_device_segmentation_cost_in_2026_and_what_determines_the_final_price.php) | $150k–$400k for a 200-bed hospital's VLAN/firewall project; upkeep 15–25% a year (vendor-affiliated, low trust) |
| C20 | [Blumira pricing](https://www.blumira.com/pricing) | Detect $12 per employee per month, unlimited log ingestion |

## Decisions for you

1. **SIEM (C20).** The likely case assumes we run free Wazuh ourselves. That takes about 500 hours a year: half of our one security person's time.
   - A managed SIEM (Blumira, the high case) costs about $173k a year in cash, but needs only about 150 hours.
   - Which should the planner treat as "likely"?
2. **Segmentation (C19)** is about half of all costs, and its sources are the weakest: vendor-affiliated planning ranges.
   - Our existing FortiGates can enforce internal zones, which might keep it near the low end.
   - Keep the range as is, or split it into "VLANs + firewall rules" now and "medical-device NAC" later?
3. **Staff time.** Should the planner's budget count staff time, or only cash?
   - About 1,700 hours a year of likely staff time = roughly 0.85 of a full-time person.
   - The one-time project hours come on top.
4. **Not priced (no public source):**
   - Health-ISAC membership: the fee depends on revenue and is not published.
   - Extra fees from the pharmacy vendor for patching.
   - Biomedical engineering time.
