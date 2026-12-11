# Chrome Web Store & Edge Add-ons Listing

## Single-Purpose Statement
PrivacyGuard inspects observable browser privacy and security signals (cookies, third-party requests, redirect chains, downloads, permission checks, and page API probes) locally on the user's device and explains them in plain English and Bangla.

---

## English Listing

### Short Description (<= 132 chars)
See cookies, trackers, hidden page activity, and risky downloads in plain English & Bangla. 100% local, zero telemetry.

### Long Description
PrivacyGuard helps everyday people understand what websites are doing behind the scenes—without jargon and without sending your data anywhere.

**What PrivacyGuard shows you:**
- **Green / Yellow / Red Cookies:** Every cookie a site sets is explained in plain language. Delete tracking cookies or non-essential cookies in one click with a 10-second Undo safety net. Essential login cookies are protected automatically.
- **Who is watching:** See how many third-party companies receive requests from the page you are visiting, with an optional tracker blocker and a one-click "This site looks broken, unblock" button.
- **Hidden behaviour alerts:** Detects hidden 1×1 or invisible iframes, unrequested popups, insecure HTTP/cross-site forms, clipboard hijacking, long redirect chains, and device fingerprinting calls (Canvas, WebGL, Audio, Fonts, WebRTC).
- **0–100 Privacy & Risk Score:** Instant Safe / Caution / Risky badge with top 3 plain-language reasons.
- **Risky Download Protection:** Pauses executable downloads, disguised double extensions (like `invoice.pdf.exe`), or unrequested downloads and explains why before you decide to keep or delete them.
- **Offline Phishing & Look-Alike Warnings:** Checks against a bundled offline threat list and warns about look-alike domains (including Bangladeshi services like bKash, Nagad, Rocket, Dutch-Bangla Bank, BRAC, and Sonali Bank).
- **Dashboard & Permissions Audit:** Weekly charts, 5,000-entry local timeline, CSV/JSON export, printable PDF report, and site permissions reset.

**100% Private by Design:**
Everything runs locally in your browser. No user accounts, no analytics, no remote scripts.

---

## বাংলা তালিকা (Bangla Listing)

### সংক্ষিপ্ত বিবরণ
সহজ বাংলা ও ইংরেজিতে দেখুন ওয়েবসাইটের কুকি, ট্র্যাকার, গোপন আচরণ ও ঝুঁকিপূর্ণ ডাউনলোড। সম্পূর্ণ লোকাল ও অফলাইন।

### বিস্তারিত বিবরণ
PrivacyGuard সাধারণ ব্যবহারকারীদের জন্য সহজ বাংলায় দেখায় কোনো ওয়েবসাইট ব্রাউজ করার সময় কী করছে:
- **সবুজ / হলুদ / লাল কুকি:** প্রতিটি কুকির সহজ কারণ দেখায় এবং এক ক্লিকে লাল ট্র্যাকিং কুকি মোছার সুবিধা দেয় (সাথে ১০ সেকেন্ডের Undo সুবিধা)। লগইন কুকি সুরক্ষিত থাকে।
- **গোপন নজরদারি ও আচরণ:** তৃতীয় পক্ষের ট্র্যাকার, লুকানো আইফ্রেম, অযাচিত পপ-আপ, ক্লিপবোর্ড পরিবর্তন, অনিরাপদ ফর্ম ও ফিঙ্গারপ্রিন্টিং শনাক্ত করে।
- **০–১০০ নিরাপত্তা স্কোর:** পাতার ঝুঁকির মাত্রা নিরাপদ / সতর্কতা / ঝুঁকিপূর্ণ হিসেবে রঙ ও আইকনসহ দেখায়।
- **ঝুঁকিপূর্ণ ডাউনলোড ও ফিশিং সুরক্ষা:** সন্দেহজনক `.exe` বা নকল ডাবল-এক্সটেনশন ডাউনলোড থামিয়ে সতর্ক করে এবং অফলাইন তালিকা ও নকল ডোমেইন থেকে সুরক্ষা দেয়।
- **সম্পূর্ণ ব্যক্তিগত:** কোনো অ্যাকাউন্ট বা সার্ভারে তথ্য পাঠানো হয় না; সবকিছু আপনার ব্রাউজারেই থাকে।

---

## Permission Justifications
See `docs/ARCHITECTURE.md` for the full permission-by-permission justification table for store reviewers.

## Screenshots Plan
1. **Popup (Simple Mode, English & Bangla):** Showing circular 0–100 gauge, Green/Yellow/Red tiles, and "Delete red cookies" button.
2. **Popup (Expert Mode):** Expanded cookie attributes, third-party tracker companies, and redirect chain.
3. **Risky Download Warning Window:** Focused red header showing `invoice.pdf.exe` paused with Cancel & Keep buttons.
4. **Full-Tab Dashboard:** Overview with 7-day SVG chart, top tracking sites, and recent warnings.
5. **Onboarding & Options:** 3-step welcome wizard and bilingual/theme controls.
