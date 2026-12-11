# Changelog

All notable changes to **PrivacyGuard** are documented in this file.

## [0.1.0] - 2026-12-07

### Added
- **Phase 1 (MVP):** Manifest V3 setup, synchronous service worker, `chrome.storage.session` / `chrome.storage.local` persistence, heuristic + Open Cookie Database + Disconnect cookie classifier (including `.bd` public-suffix support), popup with circular gauge, Simple/Expert mode, English & Bangla (`en` / `bn`) runtime switcher, Light/Dark/System themes, confirmation + 10s Undo cookie deletion, whitelist ("Trust this site"), and 3-step onboarding.
- **Phase 2 (Network & Downloads):** Observe-only `webRequest` third-party domain & company tracking, `webNavigation` redirect chain tracking, `downloads.onCreated` pause/warn/cancel monitor with focused warning window, and 5,000-entry rolling local timeline.
- **Phase 3 (Hidden Behaviour & Scoring):** `MAIN`-world and `ISOLATED`-world content scripts detecting hidden iframes, invisible overlays, unrequested popups/auto-clicks, clipboard hijacking, insecure/cross-site forms, and fingerprinting API probes (Canvas, WebGL, Audio, Fonts, WebRTC), plus tunable 0–100 risk scoring and per-tab badge updates.
- **Phase 4 (Phishing, Permissions & Dashboard):** Offline bad-domains list (`bad-domains.json`) + look-alike/phishing heuristics with full-page site warning, `chrome.contentSettings` permissions audit, full-tab Dashboard with inline SVG charts, CSV/JSON export, printable PDF report, and Options page.
- **Phase 5 (Polish & Release):** Optional `declarativeNetRequest` tracker blocking with per-site unblock, optional post-load cookie banner helper, SVG + 16/32/48/128 PNG icons, accessibility refinements, local test suite & test pages, and full documentation (`README.md`, `ARCHITECTURE.md`, `PRIVACY.md`, `TESTING.md`, `STORE_LISTING.md`, `DATA_SOURCES.md`).
