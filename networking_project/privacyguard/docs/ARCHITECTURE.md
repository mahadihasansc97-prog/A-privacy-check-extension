# PrivacyGuard Architecture

## Overview

PrivacyGuard is built with **Manifest V3**, **Vanilla JavaScript ES modules**, and **zero build step**. Because MV3 service workers are ephemeral and may terminate when idle, all per-tab runtime state is persisted in `chrome.storage.session` and long-term user data/history is persisted in `chrome.storage.local`. All event listeners are registered synchronously at the top level of `src/background/service-worker.js`.

## Component Diagram

```mermaid
flowchart LR
  subgraph WebPage["Web Page Tab"]
    MW["monitor-main.js (MAIN world)"]
    IW["monitor-isolated.js (ISOLATED world)"]
    MW -- "window.postMessage (rate-limited)" --> IW
  end

  subgraph SW["Service Worker (ES Modules)"]
    ENTRY["service-worker.js"]
    MSG["messaging.js (schema + sender validation)"]
    COOK["cookies.js & classifier.js"]
    SCORE["scoring.js"]
    REQ["requests.js (webRequest + DNR)"]
    NAV["navigation.js & phishing.js"]
    DL["downloads.js"]
    PERM["permissions-audit.js"]
    STORE["storage.js (session + local)"]
  end

  subgraph UI["Extension UI Pages"]
    POP["popup.html / popup.js"]
    DASH["dashboard.html / dashboard.js"]
    OPT["options.html / options.js"]
    WARN["download-warning & site-warning"]
  end

  IW -- "chrome.runtime.sendMessage" --> MSG
  ENTRY --> COOK & REQ & NAV & DL
  MSG --> COOK & REQ & PERM & DL & STORE
  COOK --> SCORE --> STORE
  POP & DASH & OPT & WARN -- "chrome.runtime.sendMessage" --> MSG
```

## Permission Justifications (Chrome Web Store / Edge Add-ons Review)

| Permission | Justification |
|---|---|
| `cookies` | Required to inspect cookies set by the current site and its third-party frames, classify them locally, delete user-selected/red cookies, and restore them during the 10-second Undo window. |
| `storage` | Required to store per-tab scan telemetry in `chrome.storage.session` across service-worker restarts, and user settings, whitelist, and local timeline in `chrome.storage.local`. |
| `unlimitedStorage` | Ensures the rolling 5,000-entry local timeline and per-site history never silently fail due to the default 10 MB local storage quota. |
| `tabs` | Required to read the active tab URL in the popup, update per-tab reports on activation, reload tabs after cookie cleanup when requested, and open onboarding/dashboard tabs. |
| `activeTab` | Grants scoped access to the active tab when the user interacts with the extension popup. |
| `webNavigation` | Required to observe `onBeforeNavigate`, `onCommitted`, and `onCompleted` transitions (`server_redirect`, `client_redirect`) to build redirect chains and run offline phishing checks early. |
| `webRequest` | Used in **observe-only** mode (`onBeforeRequest`, `onHeadersReceived`) to count per-tab third-party domains and map them to tracker companies, plus query third-party cookies for those domains. |
| `downloads` | Required for `downloads.onCreated` monitoring and pausing/cancelling/resuming risky downloads with user confirmation. |
| `alarms` | Used solely for the optional weekly offline-list refresh when the user explicitly enables it in Settings. |
| `declarativeNetRequest` | Powers the optional (off-by-default) "Block known trackers" ruleset (`rules/tracker-rules.json`) and per-site dynamic allow rules ("Trust" / "This site looks broken, unblock"). |
| `declarativeNetRequestFeedback` | Used to increment local blocked-tracker counts on the dashboard when tracker blocking is enabled. |
| `notifications` | Displays a concise local notification when a download from a known malicious host (`bad-domains.json`) is automatically cancelled. |
| `scripting` | Reserved for safe programmatic helper actions when needed on user-initiated actions without injecting remote code. |
| `contentSettings` | Powers the Permissions Audit in the Dashboard to inspect and reset non-default site permissions (camera, microphone, location, notifications, pop-ups, automatic downloads) on user-visited origins. |
| `<all_urls>` host permission | Needed so cookie scanning, passive content script monitoring, and third-party request observation work on whichever websites the user chooses to visit. |

## Security Boundaries

1. **Content-script isolation:** `messaging.js` verifies `sender.id === chrome.runtime.id` and rejects privileged UI commands (settings updates, cookie deletion, download actions, data clearing) unless `sender.url` belongs to the extension origin.
2. **XSS prevention:** All page-derived strings (cookie names, domains, filenames, URLs) are inserted strictly via `textContent` / `createTextNode`, never `innerHTML`.
3. **URL minimization:** Query strings and fragments are stripped via `maskUrl()` before storing URLs in the timeline or per-tab state.
4. **Strict CSP:** `script-src 'self'; object-src 'self';` — zero inline scripts, zero `eval`, zero remote scripts.
