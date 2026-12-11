# Data Sources & Licences

PrivacyGuard ships with real, open-source, locally bundled datasets so it works 100% offline.

## 1. Tracker Domains (`data/trackers.json` & `rules/tracker-rules.json`)

- **Source:** [Disconnect Tracking Protection (`services.json`)](https://github.com/disconnectme/disconnect-tracking-protection)
- **Domains bundled:** 3,599 tracker domains mapped to company & category (`advertising`, `analytics`, `social`, `fingerprinting`, `cryptomining`).
- **DNR Static Rules (`rules/tracker-rules.json`):** 3,082 `declarativeNetRequest` block rules generated from advertising, fingerprinting, and cryptomining entries in `trackers.json` (disabled by default).
- **Licence:** Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (**CC BY-NC-SA 4.0**), Copyright © Disconnect, Inc.
- **Commercial note:** Because Disconnect's `services.json` is CC BY-NC-SA 4.0, PrivacyGuard must remain non-commercial unless a separate commercial licence is obtained from Disconnect (`support@disconnect.me`).

## 2. Cookie Classification Patterns (`data/cookie-db.json`)

- **Source:** [Open Cookie Database (`open-cookie-database.json`)](https://github.com/jkwakman/Open-Cookie-Database)
- **Entries bundled:** 2,269 cookie patterns with category (`red`/`yellow`/`green`), purpose, and data controller.
- **Licence:** **Apache License 2.0**.

## 3. Malicious & Phishing Domains (`data/bad-domains.json`)

- **Sources:**
  - [URLhaus Malware Filter (`urlhaus-filter-domains-online.txt` & `urlhaus-filter-domains.txt`)](https://gitlab.com/malware-filter/urlhaus-filter) — derived from [abuse.ch URLhaus](https://urlhaus.abuse.ch/).
  - [Phishing.Database (`phishing-domains-ACTIVE.txt`)](https://github.com/Phishing-Database/Phishing.Database).
- **Entries bundled:** 15,000 active malware & phishing domains (compact offline snapshot for fast service-worker loading).
- **Licence:** URLhaus feeds are dedicated to the public domain under **CC0 1.0**; Phishing.Database is open-source community threat intelligence.

## 4. Risky Download Extensions & Consent Selectors

- `data/risky-extensions.json` and `data/consent-selectors.json` are authored directly for PrivacyGuard (MIT/project-owned).

## How to Update Bundled Lists

1. Re-run the data fetcher script or manually fetch upstream `services.json`, `open-cookie-database.json`, and URLhaus/Phishing.Database domain lists.
2. Regenerate `data/trackers.json`, `rules/tracker-rules.json`, `data/cookie-db.json`, and `data/bad-domains.json`.
3. Optionally, end-users can configure a self-hosted static HTTPS JSON URL in **Options → Optional offline list refresh** (`{ "trackers": {...}, "badDomains": [...] }`).
