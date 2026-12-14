# Compile report: Juniper Ridge Community Hospital

Profile: `profiles/juniper/profile.yaml`. Library: `data/library/`. Mode: rules + overrides.

| File | Rows |
|---|---|
| hospital.csv | 1 |
| services.csv | 9 |
| systems.csv | 19 |
| system_services.csv | 23 |
| dependencies.csv | 44 |
| vendors.csv | 10 |
| products.csv | 16 |
| system_products.csv | 20 |
| controls.csv | 23 |
| control_costs.csv | 46 |
| kev_product_matching.csv | 126 |
| kev_route_overrides.csv | 1 |
| connects_to.csv | 10 |

## Dependency rules that fired

- R01 (tag:staff_signin -> identity, always): 10 edges
- R02 (tag:on_vm -> servers, from_on_site): 1 edges
- R03 (all -> firewall, always): 17 edges
- R04 (tag:feeds_from_ehr -> ehr, always): 4 edges
- R05 (hosted -> internet, single_internet_line): 7 edges
- R06 (type:remote_access -> internet, single_internet_line): 1 edges
- R07 (type:outside_access -> internet, single_internet_line): 4 edges

## Overrides

- none

## Unknown answers

- C03 Multifactor authentication for email and remote access: unknown on SYS-BACKUP, SYS-OA-EHRVENDOR, SYS-OA-PHARMACYVENDOR (counted as missing in the worst case, as in place in the best case; verify first)
- C08 Backups with offsite copy: unknown on SYS-EHR, SYS-LIS, SYS-PACS, SYS-AD, SYS-VIRT, SYS-BACKUP (counted as missing in the worst case, as in place in the best case; verify first)
- C10 Separate administrator accounts: unknown on SYS-EHR, SYS-LIS, SYS-PACS, SYS-AD, SYS-EMAIL, SYS-FW, SYS-VIRT, SYS-BACKUP, SYS-COMMS, SYS-WKS, SYS-VPN (counted as missing in the worst case, as in place in the best case; verify first)
- C17 Endpoint detection and response (EDR): unknown on SYS-EHR, SYS-LIS, SYS-PACS, SYS-AD, SYS-BACKUP, SYS-WKS (counted as missing in the worst case, as in place in the best case; verify first)

## Outside access without MFA

- EHR vendor (Vendor VPN): MFA unknown
- Imaging vendor (TeamViewer): MFA no
- Pharmacy-cabinet vendor (Vendor VPN): MFA unknown

## Products not reviewed yet

- P-MTEXP MEDITECH Expanse (EHR, vendor-hosted cloud): unreviewed (added for Juniper)
- P-HPACS Cloud PACS (imaging archive, vendor-hosted): unreviewed (added for Juniper)
- P-HVOIP Hosted VoIP phone service: unreviewed (added for Juniper)
- P-SONICWALL SonicWall firewall (SonicOS, with SSL VPN): unreviewed (added for Juniper)
- P-HYPERV Microsoft Hyper-V (virtual server hosts): unreviewed (added for Juniper)
- P-DATTO Datto SIRIS backup appliance with cloud copy: unreviewed (added for Juniper)
- P-SCREENCONNECT ConnectWise ScreenConnect (remote support tool): unreviewed (added for Juniper)
- P-TEAMVIEWER TeamViewer (remote support tool): unreviewed (added for Juniper)
- P-VENDORVPN Vendor site-to-site VPN tunnel: unreviewed (added for Juniper)

## KEV matching rules not reviewed yet

- ConnectWise / ScreenConnect -> match P-SCREENCONNECT: The remote support tool itself
- SonicWall / SMA 100 Appliances -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / SMA100 -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / SMA100 Appliances -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / SMA1000 Appliances -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / SMA1000 appliance -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / SSLVPN SMA100 -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / Secure Remote Access (SRA) -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- SonicWall / SonicOS -> match P-SONICWALL: SonicOS is the firewall's operating system
- SonicWall / SonicOS SSLVPN -> match P-SONICWALL: The SSL VPN built into SonicOS (our remote access)
- SonicWall / SonicWall Email Security -> exclude : Separate SonicWall product (SMA / SRA remote-access appliance or Email Security), not the firewall
- TeamViewer / Desktop -> match P-TEAMVIEWER: The TeamViewer desktop client and service
- Microsoft / Hyper-V RemoteFX -> exclude : RemoteFX vGPU was removed from Windows and Hyper-V by updates in 2020-2021; not present on current Hyper-V hosts
- route override CVE-2024-53704 (P-SONICWALL): internet

## Products with no KEV matching rule (not matched yet)

- BD Alaris infusion system
- BD Pyxis MedStation ES (automated dispensing cabinets)
- Cloud PACS (imaging archive, vendor-hosted)
- Datto SIRIS backup appliance with cloud copy
- Hosted VoIP phone service
- MEDITECH Expanse (EHR, vendor-hosted cloud)
- Microsoft 365 (Exchange Online, Teams)
- Microsoft Entra ID (cloud identity; synced from AD when there is one)
- Microsoft Hyper-V (virtual server hosts)
- Third-party claims clearinghouse (SaaS)
- Vendor site-to-site VPN tunnel

## Cost scaling

- C08 Immutable offsite copy of the backups (Wasabi object storage: x0.10 by servers
- C12 Medical-device and IoT visibility platform (asset inventory): x0.30 by beds
- C12 Deploy sensors/span ports and reconcile with the biomed inve: x0.30 by beds
- C12 Keep the inventory current (new devices; retirements): x0.30 by beds
- C15 Yearly penetration test (external + internal, including Acti: x0.40 by beds
- C16 Fix test findings (configuration changes; patches; account c: x0.30 by beds
- C17 EDR on the servers that have antivirus only: x0.10 by servers
- C17 Deploy to servers and check EHR/PACS vendor compatibility: x0.20 by servers
- C17 Handle server alerts: x0.20 by servers
- C19a Zone design and firewall rules on the existing FortiGates (c: x0.25 by beds
- C19a Upkeep: rule changes and reviews (15 / 20 / 25% of the proje: x0.25 by beds
- C19a Internal staff time: map traffic, move systems into zones, p: x0.25 by beds
- C19b Medical-device network access control (NAC): identify device: x0.25 by beds
- C19b Upkeep: licences, re-discovery after changes (15 / 20 / 25% : x0.25 by beds
- C19b Internal staff time with biomedical engineering: x0.25 by beds
- C20 SIEM: self-run Wazuh (low), Huntress Managed SIEM (likely), : x0.30 by beds
- C22 Write and roll out baselines (workstations, Windows servers,: x0.30 by servers

## Assumptions

- Outside IT company manages all its clients from one tool (ScreenConnect): if that tool is breached, every hospital it serves is reachable at once.
- Outside IT company's extra hours cost $131.23/hour (GSA CALC+ median, the planner's contractor rate), because the profile says msp_rate: assumed.

## Systems no department uses (directly or through others)

- SYS-EMAIL
- SYS-BACKUP
- SYS-VPN

## Departments with no system

- none

## Defenses with no system in scope

- none

## Share of assumed answers

- all 40 answers are assumed (fictional hospital)
