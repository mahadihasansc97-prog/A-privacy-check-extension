# Privacy Policy — PrivacyGuard

**Effective date:** 2026-12-07  
**Version:** 0.1.0

## Short Version

**PrivacyGuard does not collect, transmit, sell, or share any of your data.** Everything happens 100% locally inside your browser.

---

## 1. What Data Is Stored Locally

To show you what websites are doing while you browse, PrivacyGuard stores the following information **only on your own device** inside `chrome.storage.local` and `chrome.storage.session`:

- **Your preferences:** Language (`en`/`bn`), Simple/Expert mode, theme, protection toggles, trusted sites (whitelist), and local cookie classification overrides ("Report as wrong").
- **Per-site summaries:** Hostname, score, cookie counts, observed third-party domains, and counts of hidden iframes, popups, fingerprinting signals, and forms.
- **Local timeline (rolling cap of 5,000 entries):** Timestamped events such as trackers seen, cookies deleted, warnings triggered, and flagged redirects.
- **Download records:** File name, source site (with query strings stripped), MIME type, and risk reasons for downloads observed by the download monitor.

Query strings (`?token=...`) and URL fragments (`#...`) are stripped before URLs are saved in your local timeline or per-tab state.

## 2. Why It Is Stored

This data exists solely to power the PrivacyGuard popup, Dashboard charts, Timeline, Permissions Audit, and CSV/JSON exports for **you** on your own device.

## 3. Network Activity & Third-Party Sharing

- **Zero telemetry or analytics:** PrivacyGuard has no backend server and sends zero usage data, crash reports, or browsing history anywhere.
- **Zero third-party sharing:** No data is ever shared with or sold to third parties.
- **Optional list refresh (off by default):** By default, PrivacyGuard makes **zero** network requests. Only if you manually enable "Weekly list refresh" in Options and enter an HTTPS URL of your choice will the extension fetch that static JSON file.

## 4. How to Delete Your Data

You can delete all PrivacyGuard data at any time:
1. Open **PrivacyGuard Options** (or click the gear icon in the popup) and click **Clear all local data**.
2. Or uninstall the extension from `chrome://extensions`, which immediately removes all extension storage.
