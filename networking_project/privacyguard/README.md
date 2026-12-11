# PrivacyGuard

**PrivacyGuard** is a local-first Chrome/Edge/Brave/Opera (Manifest V3) browser privacy & security extension that explains what websites are doing in plain English and natural Bangla (বাংলা).

> **100% Local:** No server, no telemetry, no analytics, no user accounts, no remote code, no build step.

---

## Features

1. **Cookie Scanner & Cleaner:** Classifies every cookie for the current site as **Green** (essential/safe), **Yellow** (analytics/long-lived/watch), or **Red** (known trackers/advertising/cross-site) with plain-language reasons. Delete red cookies, non-essential cookies, or selected cookies in one click with confirmation, a 10-second **Undo**, and tab reload prompt.
2. **Trust Whitelist & Overrides:** One-tap **Trust this site** protects essential & trusted-site cookies from auto-cleaning. **Report as wrong** lets you override any cookie classification locally.
3. **Third-Party Tracker Observer & Optional Blocker:** Maps third-party requests to known tracking companies using the bundled Disconnect list. Includes an optional `declarativeNetRequest` tracker-blocking toggle with a one-click *"This site looks broken, unblock"* escape hatch.
4. **Hidden Behaviour Detection:** Passively detects hidden `1×1` / `opacity:0` / off-screen iframes, unrequested `window.open` / auto-click popups, clipboard hijacking, insecure HTTP / cross-site forms, and fingerprinting API probes (Canvas, WebGL, AudioContext, Font enumeration, WebRTC).
5. **Risk Score (0–100) & Badge:** Computes an explainable per-tab risk score (`80–100` Safe, `50–79` Caution, `0–49` Risky) with top 3 reasons and updates the toolbar badge.
6. **Risky Download Protection:** Pauses executable/script downloads, double extensions (e.g., `invoice.pdf.exe`), MIME mismatches, or downloads started without a recent user tap, and shows a focused warning dialog (**Cancel and delete** / **Keep**). Auto-cancels downloads from hosts on the offline bad-domains list.
7. **Phishing & Look-Alike Warnings:** Checks navigations offline against URLhaus/Phishing.Database domains plus heuristics (IP hostnames, punycode `xn--`, excessive subdomains, `@` in URL, suspicious TLDs + login words, and look-alike Levenshtein checks for global & Bangladeshi brands like bKash, Nagad, Rocket, Dutch-Bangla Bank, BRAC, Sonali Bank).
8. **Dashboard, Timeline & Permissions Audit:** Full-tab dashboard with SVG weekly charts, top tracking sites/companies, 5,000-entry rolling timeline, `chrome.contentSettings` permissions audit, CSV/JSON export, and printable PDF report.
9. **Bilingual (English + বাংলা) & Accessible:** Instant in-app language switch, Simple (default) and Expert modes, Light/Dark/System themes, keyboard navigation, ARIA live regions, and `prefers-reduced-motion` support.

---

## Install via "Load unpacked"

1. Download or clone this repository so you have the `privacyguard/` folder.
2. Open Chrome, Edge, Brave, or Opera and go to `chrome://extensions` (or `edge://extensions`).
3. Turn **Developer mode** ON (top-right toggle).
4. Click **Load unpacked** and select the `privacyguard` folder (`.../networking_project/privacyguard`).
5. Complete the 3-step onboarding tab that opens automatically, and pin PrivacyGuard to your toolbar.

---

## Honest Limitations

- A website **cannot** directly read files from your computer or silently install software. PrivacyGuard only reports what is actually observable inside the browser: cookies, `localStorage`/`sessionStorage`/`IndexedDB` counts, third-party requests, permission queries, downloads, redirects, and fingerprinting API calls.
- Classifications and risk scores are **heuristic and approximate**—we always show the plain-language reason so you can judge.
- Chrome's `chrome.contentSettings` API cannot list every site you ever granted permissions to without knowing the origin; the Permissions Audit inspects sites in your local history plus any domain you enter manually.
- Chrome's built-in **Safe Browsing** continues to run alongside PrivacyGuard.

---

## FAQ

**Does my browsing history leave my computer?**
No. Everything runs locally in your browser. The only optional network request is if you explicitly enable the weekly static list refresh and provide an HTTPS URL in Options.

**Will deleting red cookies log me out?**
PrivacyGuard protects first-party essential session/auth cookies (`session`, `auth`, `token`, `csrf`, `__Host-`, `__Secure-`, etc.) from red classification and bulk deletion. If anything breaks, click **Undo** within 10 seconds or **Trust this site**.

---

## বাংলায় সংক্ষিপ্ত পরিচিতি (Bangla Overview)

**PrivacyGuard** একটি সম্পূর্ণ অফলাইন ও লোকাল ব্রাউজার এক্সটেনশন। এটি সহজ বাংলায় আপনাকে জানায় কোনো ওয়েবসাইট কী ধরনের কুকি বসাচ্ছে, কোনো ট্র্যাকার কোম্পানি নজর রাখছে কি না, গোপনে পপ-আপ বা ফিঙ্গারপ্রিন্টিং করছে কি না এবং কোনো ডাউনলোড ঝুঁকিপূর্ণ কি না।

### কীভাবে ইনস্টল করবেন:
১. ব্রাউজারে `chrome://extensions` পাতায় যান।
২. উপরের ডানদিকে **Developer mode** চালু করুন।
৩. **Load unpacked** বাটনে ক্লিক করে `privacyguard` ফোল্ডারটি সিলেক্ট করুন।
৪. পপ-আপ বা ড্যাশবোর্ডের উপরে থাকা **বাংলা | EN** বাটনে ক্লিক করে যেকোনো সময় ভাষা পরিবর্তন করুন।

### সৎ সীমাবদ্ধতা:
কোনো ওয়েবসাইট সরাসরি আপনার কম্পিউটারের ফাইল পড়তে বা গোপনে সফটওয়্যার ইনস্টল করতে পারে না। PrivacyGuard কেবল ব্রাউজারে যা দেখা যায় (কুকি, স্টোরেজ, বাইরের অনুরোধ, ডাউনলোড, রিডাইরেক্ট ও ফিঙ্গারপ্রিন্টিং সংকেত) তাই পর্যবেক্ষণ করে এবং অনুমানভিত্তিক কারণ দেখায়।

---

## Advanced Feature: AI-Powered Website Risk Explanation (`src/background/ai-analysis.js`)

- Adds an expandable **AI Security Analysis** section in the Popup (with an **Analyze Website** button) and inside Dashboard **Sites → Details**.
- Reuses the existing PrivacyGuard `SiteReport` and risk score without altering the scoring algorithm.
- Strips all cookies, auth tokens, query strings, and browsing history (`sanitizeReportForAi()`) before sending only aggregate metadata to your configured HTTPS backend—only after explicit user consent.
- Includes a transparent **Local Rule-Based Fallback** (English & Bangla, Simple & Expert) when external AI is unconfigured, offline, rate-limited, or times out, and clearly labels whether a result came from **External AI Analysis** or **Local Rule-Based Fallback**.

### Optional Secure AI Backend Setup (`backend/server.mjs`)
API keys are **never** stored in the Chrome extension. To enable external AI explanations:
1. Copy `backend/.env.example` to set environment variables (`AI_API_KEY`, `AI_API_BASE`, `AI_MODEL`).
2. Start the zero-dependency Node.js server:
   ```powershell
   node backend/server.mjs
   ```
3. In **PrivacyGuard Options**, enter `http://127.0.0.1:8787` (for local testing) or your deployed `https://...` backend URL and grant consent.

