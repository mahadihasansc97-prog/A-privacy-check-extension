/**
 * @fileoverview Typed storage wrappers and JSDoc data models for PrivacyGuard.
 * Persists ephemeral per-tab state in chrome.storage.session and long-term data
 * in chrome.storage.local so service worker restarts never lose state.
 */

/**
 * @typedef {Object} CookieRecord
 * @property {string} name
 * @property {string} domain
 * @property {string} path
 * @property {boolean} secure
 * @property {boolean} httpOnly
 * @property {string} sameSite
 * @property {boolean} session
 * @property {number|undefined} expirationDate
 * @property {boolean} isThirdParty
 * @property {"green"|"yellow"|"red"} category
 * @property {"essential"|"preference"|"analytics"|"advertising"|"unknown"} purpose
 * @property {string|null} company
 * @property {Array<{key: string, params?: Array<string>}>} reasons
 * @property {string} storeId
 * @property {Object|undefined} partitionKey
 * @property {boolean} protected
 */

/**
 * @typedef {Object} ThirdPartyDomainEntry
 * @property {string} domain
 * @property {string|null} company
 * @property {string} category
 * @property {number} requestCount
 */

/**
 * @typedef {Object} FingerprintingSignals
 * @property {number} canvas
 * @property {number} webgl
 * @property {number} audio
 * @property {number} fonts
 * @property {number} webrtc
 * @property {number} screen
 */

/**
 * @typedef {Object} SiteReport
 * @property {string} site
 * @property {string} origin
 * @property {number} scannedAt
 * @property {Array<CookieRecord>} cookies
 * @property {{green: number, yellow: number, red: number}} counts
 * @property {Array<ThirdPartyDomainEntry>} thirdPartyDomains
 * @property {{localStorageKeys: number, sessionStorageKeys: number, indexedDbDatabases: number}} storage
 * @property {Array<string>} redirectChain
 * @property {number} hiddenIframes
 * @property {number} popupAttempts
 * @property {FingerprintingSignals} fingerprinting
 * @property {Array<string>} permissionsRequested
 * @property {Array<number>} downloads
 * @property {number} clipboardEvents
 * @property {number} insecureForms
 * @property {number} score
 * @property {"safe"|"caution"|"risky"} verdict
 * @property {Array<{key: string, params?: Array<string>, penalty?: number}>} scoreReasons
 * @property {boolean} isWhitelisted
 * @property {boolean} trackerUnblocked
 * @property {boolean} isHttp
 * @property {string|null} lookalikeOf
 * @property {boolean} isBadDomain
 */

/**
 * @typedef {Object} Settings
 * @property {"bn"|"en"} language
 * @property {"simple"|"expert"} mode
 * @property {"system"|"light"|"dark"} theme
 * @property {Array<string>} whitelist
 * @property {"off"|"onTabClose"|"onBrowserClose"} autoCleanRed
 * @property {boolean} downloadProtection
 * @property {boolean} blockKnownTrackers
 * @property {boolean} phishingProtection
 * @property {boolean} cookieBannerHelper
 * @property {"off"|"weekly"} listUpdates
 * @property {string} listUpdateUrl
 * @property {boolean} onboardingDone
 * @property {Array<string>} unblockedSites
 */

/**
 * @typedef {Object} TimelineEntry
 * @property {string} id
 * @property {number} timestamp
 * @property {string} site
 * @property {"cookie_set"|"auto_delete"|"manual_delete"|"tracker_seen"|"download"|"warning"|"redirect_flagged"|"hidden_behavior"} type
 * @property {string} detail
 * @property {Object} [meta]
 */

/**
 * @typedef {Object} DownloadRecord
 * @property {number} id
 * @property {string} url
 * @property {string} finalUrl
 * @property {string} referrer
 * @property {string} sourceSite
 * @property {string} filename
 * @property {string} mime
 * @property {number} fileSize
 * @property {number} timestamp
 * @property {boolean} risky
 * @property {Array<string>} reasons
 * @property {"paused"|"kept"|"cancelled"|"completed"|"safe"} status
 */

const SETTINGS_KEY = 'pg_settings';
const TIMELINE_KEY = 'pg_timeline';
const SITE_HISTORY_KEY = 'pg_site_history';
const COOKIE_OVERRIDES_KEY = 'pg_cookie_overrides';
const DOWNLOADS_KEY = 'pg_downloads';
const STATS_KEY = 'pg_stats';
const TAB_STATE_PREFIX = 'pg_tab_';
const UNDO_KEY = 'pg_undo_batch';
const LAST_GESTURE_PREFIX = 'pg_gesture_';
const PHISH_BYPASS_KEY = 'pg_phish_bypass';

const MAX_TIMELINE_ENTRIES = 5000;
const MAX_SITE_HISTORY = 500;
const MAX_DOWNLOAD_RECORDS = 500;

/** @type {Settings} */
export const DEFAULT_SETTINGS = {
  language: 'en',
  mode: 'simple',
  theme: 'system',
  whitelist: [],
  autoCleanRed: 'off',
  downloadProtection: true,
  blockKnownTrackers: false,
  phishingProtection: true,
  cookieBannerHelper: false,
  listUpdates: 'off',
  listUpdateUrl: '',
  onboardingDone: false,
  unblockedSites: [],
  aiBackendUrl: '',
  aiConsent: false,
};

/**
 * Strip query strings and fragments from a URL before storing locally.
 * @param {string} rawUrl
 * @returns {string}
 */
export function maskUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return rawUrl.split('?')[0].split('#')[0];
  }
}

/**
 * Extract normalized lowercase hostname from a URL.
 * @param {string} rawUrl
 * @returns {string}
 */
export function extractHostname(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Safely read from chrome.storage.local.
 * @param {string|Array<string>} keys
 * @returns {Promise<Object>}
 */
export async function localGet(keys) {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return {};
  try {
    return await chrome.storage.local.get(keys);
  } catch (err) {
    console.warn('PrivacyGuard localGet failed:', err);
    return {};
  }
}

/**
 * Safely write to chrome.storage.local.
 * @param {Object} items
 * @returns {Promise<boolean>}
 */
export async function localSet(items) {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return false;
  try {
    await chrome.storage.local.set(items);
    return true;
  } catch (err) {
    console.warn('PrivacyGuard localSet failed:', err);
    return false;
  }
}

/**
 * Safely read from chrome.storage.session.
 * @param {string|Array<string>} keys
 * @returns {Promise<Object>}
 */
export async function sessionGet(keys) {
  if (typeof chrome === 'undefined' || !chrome.storage?.session) return {};
  try {
    return await chrome.storage.session.get(keys);
  } catch (err) {
    console.warn('PrivacyGuard sessionGet failed:', err);
    return {};
  }
}

/**
 * Safely write to chrome.storage.session.
 * @param {Object} items
 * @returns {Promise<boolean>}
 */
export async function sessionSet(items) {
  if (typeof chrome === 'undefined' || !chrome.storage?.session) return false;
  try {
    await chrome.storage.session.set(items);
    return true;
  } catch (err) {
    console.warn('PrivacyGuard sessionSet failed:', err);
    return false;
  }
}

/**
 * Safely remove from chrome.storage.session.
 * @param {string|Array<string>} keys
 * @returns {Promise<void>}
 */
export async function sessionRemove(keys) {
  try {
    await chrome.storage.session.remove(keys);
  } catch (err) {
    console.warn('PrivacyGuard sessionRemove failed:', err);
  }
}

/**
 * Get current user settings merged with defaults.
 * @returns {Promise<Settings>}
 */
export async function getSettings() {
  const data = await localGet(SETTINGS_KEY);
  const stored = data[SETTINGS_KEY] || {};
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    whitelist: Array.isArray(stored.whitelist) ? stored.whitelist : [],
    unblockedSites: Array.isArray(stored.unblockedSites) ? stored.unblockedSites : [],
  };
}

/**
 * Update user settings partially.
 * @param {Partial<Settings>} patch
 * @returns {Promise<Settings>}
 */
export async function updateSettings(patch) {
  const current = await getSettings();
  const next = { ...current, ...patch };
  await localSet({ [SETTINGS_KEY]: next });
  return next;
}

/**
 * Create a fresh empty per-tab telemetry state.
 * @param {number} tabId
 * @param {string} [url]
 * @returns {Object}
 */
export function createEmptyTabState(tabId, url = '') {
  return {
    tabId,
    url: maskUrl(url),
    site: extractHostname(url),
    origin: (() => {
      try {
        return url ? new URL(url).origin : '';
      } catch {
        return '';
      }
    })(),
    thirdPartyCounts: {},
    redirectChain: url ? [maskUrl(url)] : [],
    redirectFlagged: false,
    hiddenIframes: 0,
    popupAttempts: 0,
    clipboardEvents: 0,
    insecureForms: 0,
    fingerprinting: {
      canvas: 0,
      webgl: 0,
      audio: 0,
      fonts: 0,
      webrtc: 0,
      screen: 0,
    },
    storage: {
      localStorageKeys: 0,
      sessionStorageKeys: 0,
      indexedDbDatabases: 0,
    },
    permissionsRequested: [],
    downloads: [],
    lastReport: null,
    updatedAt: Date.now(),
  };
}

/**
 * Get per-tab state from session storage.
 * @param {number} tabId
 * @returns {Promise<Object>}
 */
export async function getTabState(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return createEmptyTabState(-1);
  const key = `${TAB_STATE_PREFIX}${tabId}`;
  const res = await sessionGet(key);
  return res[key] || createEmptyTabState(tabId);
}

/**
 * Save per-tab state to session storage.
 * @param {number} tabId
 * @param {Object} state
 * @returns {Promise<void>}
 */
export async function setTabState(tabId, state) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  const key = `${TAB_STATE_PREFIX}${tabId}`;
  state.updatedAt = Date.now();
  await sessionSet({ [key]: state });
}

/**
 * Clear per-tab state on tab close.
 * @param {number} tabId
 * @returns {Promise<void>}
 */
export async function clearTabState(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  await sessionRemove([`${TAB_STATE_PREFIX}${tabId}`, `${LAST_GESTURE_PREFIX}${tabId}`]);
}

/**
 * Record last trusted user gesture timestamp for a tab.
 * @param {number} tabId
 * @param {number} timestamp
 * @returns {Promise<void>}
 */
export async function setLastUserGesture(tabId, timestamp) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  await sessionSet({ [`${LAST_GESTURE_PREFIX}${tabId}`]: timestamp });
}

/**
 * Retrieve last trusted user gesture timestamp for a tab.
 * @param {number} tabId
 * @returns {Promise<number>}
 */
export async function getLastUserGesture(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) return 0;
  const key = `${LAST_GESTURE_PREFIX}${tabId}`;
  const res = await sessionGet(key);
  return Number(res[key] || 0);
}

/**
 * Append an entry to the rolling local timeline (capped at 5,000 entries).
 * @param {Omit<TimelineEntry, 'id'|'timestamp'>} entry
 * @returns {Promise<void>}
 */
export async function appendTimeline(entry) {
  const data = await localGet(TIMELINE_KEY);
  const list = Array.isArray(data[TIMELINE_KEY]) ? data[TIMELINE_KEY] : [];
  list.unshift({
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: Date.now(),
    site: entry.site || '',
    type: entry.type,
    detail: entry.detail || '',
    meta: entry.meta || {},
  });
  if (list.length > MAX_TIMELINE_ENTRIES) {
    list.length = MAX_TIMELINE_ENTRIES;
  }
  await localSet({ [TIMELINE_KEY]: list });
}

/**
 * Read the local timeline entries.
 * @returns {Promise<Array<TimelineEntry>>}
 */
export async function getTimeline() {
  const data = await localGet(TIMELINE_KEY);
  return Array.isArray(data[TIMELINE_KEY]) ? data[TIMELINE_KEY] : [];
}

/**
 * Save or update a site's summary in local site history.
 * @param {SiteReport} report
 * @returns {Promise<void>}
 */
export async function saveSiteSummary(report) {
  if (!report || !report.site) return;
  const data = await localGet(SITE_HISTORY_KEY);
  const history = data[SITE_HISTORY_KEY] && typeof data[SITE_HISTORY_KEY] === 'object' ? data[SITE_HISTORY_KEY] : {};

  const prev = history[report.site] || { visitCount: 0, history: [] };
  const snapshot = {
    scannedAt: report.scannedAt,
    score: report.score,
    verdict: report.verdict,
    counts: report.counts,
    trackerCount: (report.thirdPartyDomains || []).filter((d) => d.company).length,
  };
  const prevSnapshots = Array.isArray(prev.history) ? prev.history : [];
  const lastSnap = prevSnapshots[0];
  const nextHistory =
    !lastSnap || report.scannedAt - lastSnap.scannedAt > 30000 || lastSnap.score !== report.score
      ? [snapshot, ...prevSnapshots].slice(0, 20)
      : prevSnapshots;

  history[report.site] = {
    site: report.site,
    origin: report.origin,
    lastVisit: report.scannedAt,
    visitCount: (prev.visitCount || 0) + (lastSnap && report.scannedAt - lastSnap.scannedAt < 60000 ? 0 : 1),
    score: report.score,
    verdict: report.verdict,
    counts: report.counts,
    thirdPartyDomains: report.thirdPartyDomains,
    scoreReasons: report.scoreReasons,
    hiddenIframes: report.hiddenIframes,
    popupAttempts: report.popupAttempts,
    fingerprinting: report.fingerprinting,
    clipboardEvents: report.clipboardEvents,
    insecureForms: report.insecureForms,
    redirectChain: report.redirectChain,
    storage: report.storage,
    history: nextHistory,
  };

  // Prune oldest if over limit
  const keys = Object.keys(history);
  if (keys.length > MAX_SITE_HISTORY) {
    keys
      .sort((a, b) => (history[a].lastVisit || 0) - (history[b].lastVisit || 0))
      .slice(0, keys.length - MAX_SITE_HISTORY)
      .forEach((k) => delete history[k]);
  }

  await localSet({ [SITE_HISTORY_KEY]: history });
}

/**
 * Get all site summaries keyed by hostname.
 * @returns {Promise<Object<string, Object>>}
 */
export async function getSiteHistory() {
  const data = await localGet(SITE_HISTORY_KEY);
  return data[SITE_HISTORY_KEY] && typeof data[SITE_HISTORY_KEY] === 'object' ? data[SITE_HISTORY_KEY] : {};
}

/**
 * Delete a site from site history.
 * @param {string} site
 * @returns {Promise<void>}
 */
export async function deleteSiteFromHistory(site) {
  const history = await getSiteHistory();
  delete history[site];
  await localSet({ [SITE_HISTORY_KEY]: history });
}

/**
 * Get user cookie classification overrides ("Report as wrong").
 * @returns {Promise<Object<string, "green"|"yellow"|"red">>}
 */
export async function getCookieOverrides() {
  const data = await localGet(COOKIE_OVERRIDES_KEY);
  return data[COOKIE_OVERRIDES_KEY] && typeof data[COOKIE_OVERRIDES_KEY] === 'object'
    ? data[COOKIE_OVERRIDES_KEY]
    : {};
}

/**
 * Save a user cookie classification override per cookie name.
 * @param {string} cookieName
 * @param {"green"|"yellow"|"red"} category
 * @returns {Promise<Object>}
 */
export async function setCookieOverride(cookieName, category) {
  const overrides = await getCookieOverrides();
  overrides[cookieName] = category;
  await localSet({ [COOKIE_OVERRIDES_KEY]: overrides });
  return overrides;
}

/**
 * Save a temporary undo batch of deleted cookies (10s window).
 * @param {Array<Object>} cookies
 * @returns {Promise<void>}
 */
export async function saveUndoBatch(cookies) {
  await sessionSet({
    [UNDO_KEY]: {
      createdAt: Date.now(),
      cookies,
    },
  });
}

/**
 * Retrieve and clear the temporary undo batch if within 15s.
 * @returns {Promise<Array<Object>|null>}
 */
export async function popUndoBatch() {
  const data = await sessionGet(UNDO_KEY);
  const batch = data[UNDO_KEY];
  await sessionRemove(UNDO_KEY);
  if (!batch || !Array.isArray(batch.cookies)) return null;
  if (Date.now() - batch.createdAt > 15000) return null;
  return batch.cookies;
}

/**
 * Save or update a download record.
 * @param {DownloadRecord} record
 * @returns {Promise<void>}
 */
export async function saveDownloadRecord(record) {
  const data = await localGet(DOWNLOADS_KEY);
  const list = Array.isArray(data[DOWNLOADS_KEY]) ? data[DOWNLOADS_KEY] : [];
  const idx = list.findIndex((d) => d.id === record.id);
  if (idx >= 0) {
    list[idx] = { ...list[idx], ...record };
  } else {
    list.unshift(record);
  }
  if (list.length > MAX_DOWNLOAD_RECORDS) {
    list.length = MAX_DOWNLOAD_RECORDS;
  }
  await localSet({ [DOWNLOADS_KEY]: list });
}

/**
 * Retrieve stored download records.
 * @returns {Promise<Array<DownloadRecord>>}
 */
export async function getDownloadRecords() {
  const data = await localGet(DOWNLOADS_KEY);
  return Array.isArray(data[DOWNLOADS_KEY]) ? data[DOWNLOADS_KEY] : [];
}

/**
 * Increment aggregate local statistics counters (e.g. redCookiesRemoved, warningsTriggered, dailyTrackerCounts).
 * @param {Object} delta
 * @returns {Promise<void>}
 */
export async function incrementStats(delta) {
  const data = await localGet(STATS_KEY);
  const stats = data[STATS_KEY] || {
    redCookiesRemoved: 0,
    warningsTriggered: 0,
    dailyTrackers: {},
    dailyBlocked: {},
    topCompanies: {},
  };
  if (delta.redCookiesRemoved) {
    stats.redCookiesRemoved = (stats.redCookiesRemoved || 0) + delta.redCookiesRemoved;
  }
  if (delta.warningsTriggered) {
    stats.warningsTriggered = (stats.warningsTriggered || 0) + delta.warningsTriggered;
  }
  const dayKey = new Date().toISOString().slice(0, 10);
  if (delta.trackerSeen) {
    stats.dailyTrackers = stats.dailyTrackers || {};
    stats.dailyTrackers[dayKey] = (stats.dailyTrackers[dayKey] || 0) + delta.trackerSeen;
  }
  if (delta.trackerBlocked) {
    stats.dailyBlocked = stats.dailyBlocked || {};
    stats.dailyBlocked[dayKey] = (stats.dailyBlocked[dayKey] || 0) + delta.trackerBlocked;
  }
  if (delta.company) {
    stats.topCompanies = stats.topCompanies || {};
    stats.topCompanies[delta.company] = (stats.topCompanies[delta.company] || 0) + 1;
  }
  await localSet({ [STATS_KEY]: stats });
}

/**
 * Get aggregate local statistics.
 * @returns {Promise<Object>}
 */
export async function getStats() {
  const data = await localGet(STATS_KEY);
  return data[STATS_KEY] || {
    redCookiesRemoved: 0,
    warningsTriggered: 0,
    dailyTrackers: {},
    dailyBlocked: {},
    topCompanies: {},
  };
}

/**
 * Record a temporary per-session phishing bypass when user clicks "Continue anyway".
 * @param {string} hostname
 * @returns {Promise<void>}
 */
export async function addPhishBypass(hostname) {
  const data = await sessionGet(PHISH_BYPASS_KEY);
  const set = new Set(Array.isArray(data[PHISH_BYPASS_KEY]) ? data[PHISH_BYPASS_KEY] : []);
  set.add(hostname.toLowerCase());
  await sessionSet({ [PHISH_BYPASS_KEY]: [...set] });
}

/**
 * Check if a hostname has a temporary session phishing bypass.
 * @param {string} hostname
 * @returns {Promise<boolean>}
 */
export async function hasPhishBypass(hostname) {
  const data = await sessionGet(PHISH_BYPASS_KEY);
  const list = Array.isArray(data[PHISH_BYPASS_KEY]) ? data[PHISH_BYPASS_KEY] : [];
  return list.includes(hostname.toLowerCase());
}

/**
 * Clear all PrivacyGuard data from local and session storage (except default settings).
 * @returns {Promise<void>}
 */
export async function clearAllData() {
  try {
    await chrome.storage.local.clear();
    await chrome.storage.session.clear();
    await localSet({ [SETTINGS_KEY]: { ...DEFAULT_SETTINGS, onboardingDone: true } });
  } catch (err) {
    console.warn('PrivacyGuard clearAllData failed:', err);
  }
}
