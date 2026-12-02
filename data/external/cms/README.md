# CMS hospital profile data

`cms_nj_profile.json` holds aggregate counts (no individual hospitals) computed from the CMS Hospital General Information CSV, retrieved Dec 2, 2026.

The raw CSV couldn't be downloaded from the command line (the CMS site blocks automated downloads, HTTP 403), so the counts were computed in a browser from the full file. To keep the raw CSV as well, download it from the `source_url` in the JSON and save it here as `hospital_general_information.csv`.

Most common NJ acute-care profile (61 hospitals): Voluntary non-profit - Private (49/61, 80%), with emergency services (55/61, 90%), birthing-friendly designation (45/61), overall rating 3 stars (20/61; median 3).
