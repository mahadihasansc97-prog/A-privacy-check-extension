# PrivacyGuard Testing Guide & Checklist

## Automated Unit Verification

Run the Node.js unit & integrity test suite from the `privacyguard/` directory:

```powershell
node tests/unit.test.mjs
```

This verifies:
- `manifest.json` structure, permissions, and locale keys (`en` and `bn` parity).
- All bundled JSON data files (`trackers.json`, `cookie-db.json`, `bad-domains.json`, `risky-extensions.json`, `consent-selectors.json`, `rules/tracker-rules.json`).
- Public-suffix `.bd` / `.co.uk` registrable domain parsing and cookie classification (essential cookies never marked red, known trackers marked red, overrides respected).
- Risk scoring weights, caps, verdict bands, and `bad-domains.json` <= 10 enforcement.
- Phishing heuristics (Levenshtein look-alikes for `bkash`, `paypal`, `google`, punycode, `@` in URL, IP hostnames).
- Download risk checks (`.exe`, double extensions, MIME mismatch, no user gesture).

---

## Local Test Pages (`docs/test-pages/`)

Serve `docs/test-pages/` locally (for example, `npx serve docs/test-pages` or `python -m http.server 8080`) or open the HTML files directly (note: `http://localhost:8080` is recommended so cookies, forms, and `webRequest`/`webNavigation` behave identically to real websites).

| Test Page | What It Tests | Expected Result |
|---|---|---|
| `clean-normal.html` | Baseline normal site | Score 90–100 (Safe / Green), 0 hidden iframes, 0 popups, 0 fingerprinting flags. |
| `hidden-behavior.html` | Hidden `1×1` & `display:none` iframes, invisible overlay, unrequested `window.open`, clipboard hijacking, insecure HTTP/cross-site form | Each hidden behaviour triggers **once**; popup "What this site is doing" lists hidden frames, popups, clipboard, insecure forms; risk score drops accordingly. |
| `fingerprinting.html` | Canvas `toDataURL`, WebGL `getParameter(RENDERER)`, OfflineAudioContext, > 8 `document.fonts.check`, `RTCPeerConnection` | Popup shows fingerprinting signals (`canvas, webgl, audio, fonts, webrtc`) and deducts exact scoring penalties. |
| `download-risk.html` | Automatic / clicked `.exe` and disguised `invoice.pdf.exe` download | Download is paused immediately; Download Warning popup opens with Cancel and delete / Keep options. |
| `phishing-test.html` | Links to look-alike & suspicious URLs (e.g. `http://bkash-login-verify.xyz`, `http://paypa1.com`) | Navigating triggers `site-warning.html` with "Go back to safety" and "Continue anyway". |

---

## Manual Acceptance Checklist (Phases 1–5)

### Phase 1: MVP
- [ ] Extension loads cleanly in `chrome://extensions` via **Load unpacked** with zero console errors.
- [ ] Fresh install opens `onboarding.html` (3 steps + pin tip).
- [ ] On 5 popular websites (e.g., news, e-commerce, search, video, docs), popup displays accurate Green/Yellow/Red cookie counts and plain-language reasons.
- [ ] Clicking **Delete red cookies** shows confirmation count, removes red cookies, shows 10s **Undo** and **Reload tab**, and does **not** log you out of essential sessions.
- [ ] **Trust this site** marks the site whitelisted and prevents auto-cleaning.
- [ ] **বাংলা | EN** toggle switches all UI strings instantly; Light/Dark themes apply cleanly.

### Phase 2: Network & Downloads
- [ ] "X companies are watching you on this page" matches third-party domains seen in DevTools Network tab.
- [ ] Redirect chains appear as `a.com → b.com → c.com` and chains > 3 hops are flagged.
- [ ] Downloading a test `.exe` / `invoice.pdf.exe` pauses the download and opens the Download Warning window; **Cancel and delete** removes it; **Keep** resumes it.
- [ ] Timeline in Dashboard records tracker, delete, and download events.

### Phase 3: Hidden Behaviour & Scoring
- [ ] Opening `hidden-behavior.html` and `fingerprinting.html` triggers each detection **once** and updates the toolbar badge score and colour.
- [ ] Opening `clean-normal.html` does **not** trigger false-positive hidden behaviour or fingerprinting flags.

### Phase 4: Phishing, Permissions & Dashboard
- [ ] Navigating to a look-alike or bad-domain test URL triggers `site-warning.html`.
- [ ] Dashboard renders Overview SVG chart, Top 10 sites, Top companies, Sites table, Timeline filters, Downloads list, and Permissions audit.
- [ ] **Export Timeline CSV** and **Export Report JSON** download valid files that open cleanly.
- [ ] **Print / Save PDF** produces a clean printable report.

### Phase 5: Polish & Release
- [ ] Enabling **Block known trackers** activates `declarativeNetRequest` ruleset; clicking **"This site looks broken, unblock"** adds a dynamic per-site allow rule.
- [ ] Optional **Auto-reject cookie banners** runs only after page load when enabled and never clicks "Accept all".
- [ ] Keyboard navigation (`Tab`, `Enter`, `Space`) reaches every control with visible focus rings.
