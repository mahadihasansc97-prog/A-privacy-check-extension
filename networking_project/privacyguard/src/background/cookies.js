/**
 * @fileoverview Cookie scanner, cleaner, undo/restore, and SiteReport builder.
 */

import {
  classifyCookie,
  getCookieDbIndex,
  getRegistrableDomain,
  getTrackersMap,
  isEssentialCookieName,
} from './classifier.js';
import { assessUrlSafety } from './phishing.js';
import { calculateRiskScore, updateTabBadge } from './scoring.js';
import {
  appendTimeline,
  extractHostname,
  getCookieOverrides,
  getSettings,
  getTabState,
  incrementStats,
  maskUrl,
  popUndoBatch,
  saveSiteSummary,
  saveUndoBatch,
  setTabState,
} from './storage.js';

const scanTimers = new Map();

/**
 * Check if a URL is scannable (http/https only).
 * @param {string} url
 * @returns {boolean}
 */
export function isScannableUrl(url) {
  return typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));
}

/**
 * Build a full URL for a chrome.cookies.Cookie (needed for remove and set).
 * @param {chrome.cookies.Cookie} cookie
 * @returns {string}
 */
export function buildCookieUrl(cookie) {
  const host = String(cookie.domain || '').replace(/^\.+/, '');
  const protocol = cookie.secure ? 'https:' : 'http:';
  const path = cookie.path || '/';
  return `${protocol}//${host}${path.startsWith('/') ? path : `/${path}`}`;
}

/**
 * Safely query chrome.cookies.getAll.
 * @param {chrome.cookies.GetAllDetails} details
 * @returns {Promise<Array<chrome.cookies.Cookie>>}
 */
async function safeGetAllCookies(details) {
  try {
    return await chrome.cookies.getAll(details);
  } catch (err) {
    // Fallback without partitionKey if Chrome rejects undefined/unsupported partitionKey
    if (details.partitionKey) {
      try {
        const clone = { ...details };
        delete clone.partitionKey;
        return await chrome.cookies.getAll(clone);
      } catch {
        return [];
      }
    }
    console.debug('PrivacyGuard safeGetAllCookies error:', err?.message);
    return [];
  }
}

/**
 * Gather all raw cookies associated with a tab URL and its observed third-party domains.
 * @param {string} url
 * @param {Array<string>} thirdPartyDomains
 * @returns {Promise<Array<chrome.cookies.Cookie>>}
 */
export async function gatherSiteCookies(url, thirdPartyDomains = []) {
  if (!isScannableUrl(url)) return [];
  const hostname = extractHostname(url);
  const regDomain = getRegistrableDomain(hostname);

  const queries = [
    safeGetAllCookies({ url }),
  ];
  if (regDomain) {
    queries.push(safeGetAllCookies({ domain: regDomain }));
  }

  // Also query partitioned cookies if supported
  let topLevelSite = '';
  try {
    const parsed = new URL(url);
    topLevelSite = `${parsed.protocol}//${regDomain || parsed.hostname}`;
  } catch {
    topLevelSite = '';
  }
  if (topLevelSite) {
    queries.push(safeGetAllCookies({ url, partitionKey: { topLevelSite } }));
  }

  // Query each observed third-party domain explicitly (capped to avoid excessive calls)
  const uniqueTpRegs = new Set();
  for (const tp of thirdPartyDomains.slice(0, 60)) {
    const tpReg = getRegistrableDomain(tp);
    if (tpReg && tpReg !== regDomain) {
      uniqueTpRegs.add(tpReg);
    }
  }
  for (const tpReg of uniqueTpRegs) {
    queries.push(safeGetAllCookies({ domain: tpReg }));
    if (topLevelSite) {
      queries.push(safeGetAllCookies({ domain: tpReg, partitionKey: { topLevelSite } }));
    }
  }

  const results = await Promise.all(queries);
  const dedup = new Map();
  for (const list of results) {
    for (const c of list) {
      const pk = c.partitionKey ? JSON.stringify(c.partitionKey) : '';
      const key = `${c.storeId}|${c.domain}|${c.path}|${c.name}|${pk}`;
      if (!dedup.has(key)) {
        dedup.set(key, c);
      }
    }
  }
  return [...dedup.values()];
}

/**
 * Scan a tab, classify all its cookies, compute risk score, update badge and storage.
 * @param {number} tabId
 * @param {string} [overrideUrl]
 * @returns {Promise<import('./storage.js').SiteReport|null>}
 */
export async function scanTab(tabId, overrideUrl = '') {
  if (typeof tabId !== 'number' || tabId < 0) return null;

  let tabUrl = overrideUrl;
  if (!tabUrl) {
    try {
      const tab = await chrome.tabs.get(tabId);
      tabUrl = tab?.url || '';
    } catch {
      return null;
    }
  }

  if (!isScannableUrl(tabUrl)) {
    await updateTabBadge(tabId, null, 'neutral');
    return null;
  }

  const settings = await getSettings();
  const state = await getTabState(tabId);
  const hostname = extractHostname(tabUrl);
  const regDomain = getRegistrableDomain(hostname);
  const isWhitelisted =
    settings.whitelist.includes(hostname) || settings.whitelist.includes(regDomain);
  const trackerUnblocked =
    settings.unblockedSites.includes(hostname) || settings.unblockedSites.includes(regDomain);

  const trackers = await getTrackersMap();
  const cookieIndex = await getCookieDbIndex();
  const overrides = await getCookieOverrides();

  const observedTpDomains = Object.keys(state.thirdPartyCounts || {});
  const rawCookies = await gatherSiteCookies(tabUrl, observedTpDomains);

  const classified = await Promise.all(
    rawCookies.map((c) =>
      classifyCookie(c, hostname, {
        isWhitelisted,
        overrides,
        trackers,
        cookieIndex,
      })
    )
  );

  // Sort red -> yellow -> green, then alphabetically
  const order = { red: 0, yellow: 1, green: 2 };
  classified.sort((a, b) => order[a.category] - order[b.category] || a.name.localeCompare(b.name));

  const counts = { green: 0, yellow: 0, red: 0 };
  for (const c of classified) {
    counts[c.category]++;
  }

  const thirdPartyDomains = Object.entries(state.thirdPartyCounts || {})
    .map(([domain, info]) => ({
      domain,
      company: info.company || null,
      category: info.category || 'unknown',
      requestCount: info.count || 1,
    }))
    .sort((a, b) => b.requestCount - a.requestCount);

  const safety = await assessUrlSafety(tabUrl);
  const isHttp = tabUrl.startsWith('http://');
  const riskyDownloadsNoGesture = (state.downloads || []).filter((d) => d.riskyNoGesture).length;

  const { score, verdict, scoreReasons } = calculateRiskScore({
    counts,
    thirdPartyDomains,
    fingerprinting: state.fingerprinting,
    hiddenIframes: state.hiddenIframes,
    popupAttempts: state.popupAttempts,
    redirectChain: state.redirectChain,
    isHttp,
    insecureForms: state.insecureForms,
    isBadDomain: safety.isBadDomain,
    lookalikeOf: safety.lookalikeOf,
    clipboardEvents: state.clipboardEvents,
    riskyDownloadsNoGesture,
  });

  /** @type {import('./storage.js').SiteReport} */
  const report = {
    site: hostname,
    origin: (() => {
      try {
        return new URL(tabUrl).origin;
      } catch {
        return '';
      }
    })(),
    scannedAt: Date.now(),
    cookies: classified,
    counts,
    thirdPartyDomains,
    storage: state.storage || { localStorageKeys: 0, sessionStorageKeys: 0, indexedDbDatabases: 0 },
    redirectChain: state.redirectChain || [maskUrl(tabUrl)],
    hiddenIframes: state.hiddenIframes || 0,
    popupAttempts: state.popupAttempts || 0,
    fingerprinting: state.fingerprinting || {
      canvas: 0,
      webgl: 0,
      audio: 0,
      fonts: 0,
      webrtc: 0,
      screen: 0,
    },
    permissionsRequested: state.permissionsRequested || [],
    downloads: (state.downloads || []).map((d) => d.id),
    clipboardEvents: state.clipboardEvents || 0,
    insecureForms: state.insecureForms || 0,
    score,
    verdict,
    scoreReasons,
    isWhitelisted,
    trackerUnblocked,
    isHttp,
    lookalikeOf: safety.lookalikeOf,
    isBadDomain: safety.isBadDomain,
  };

  state.site = hostname;
  state.url = maskUrl(tabUrl);
  state.lastReport = report;
  await setTabState(tabId, state);
  await updateTabBadge(tabId, score, verdict);
  await saveSiteSummary(report);

  return report;
}

/**
 * Debounce scanning for a tab so rapid cookie/request events don't thrash.
 * @param {number} tabId
 * @param {number} [delayMs=300]
 */
export function scheduleTabScan(tabId, delayMs = 300) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  if (scanTimers.has(tabId)) {
    clearTimeout(scanTimers.get(tabId));
  }
  const timer = setTimeout(() => {
    scanTimers.delete(tabId);
    scanTab(tabId).catch((err) => console.debug('PrivacyGuard scheduleTabScan failed:', err));
  }, delayMs);
  scanTimers.set(tabId, timer);
}

/**
 * Remove a list of cookies via chrome.cookies.remove and store an Undo snapshot.
 * Never deletes essential first-party cookies unless explicitly forced by single/manual selection.
 * @param {Array<import('./storage.js').CookieRecord>} cookiesToRemove
 * @param {string} site
 * @param {"manual_delete"|"auto_delete"} logType
 * @returns {Promise<{deletedCount: number, skippedProtected: number}>}
 */
export async function deleteCookiesList(cookiesToRemove, site, logType = 'manual_delete') {
  const removedSnapshots = [];
  let deletedCount = 0;
  let skippedProtected = 0;
  let redRemoved = 0;

  for (const c of cookiesToRemove) {
    if (logType === 'auto_delete' && (c.protected || (!c.isThirdParty && isEssentialCookieName(c.name)))) {
      skippedProtected++;
      continue;
    }
    const details = {
      url: buildCookieUrl(c),
      name: c.name,
      storeId: c.storeId || '0',
    };
    if (c.partitionKey) {
      details.partitionKey = c.partitionKey;
    }

    try {
      const removed = await chrome.cookies.remove(details);
      if (removed) {
        deletedCount++;
        if (c.category === 'red') redRemoved++;
        removedSnapshots.push({
          url: details.url,
          name: c.name,
          value: '',
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSite: c.sameSite,
          expirationDate: c.expirationDate,
          storeId: c.storeId,
          partitionKey: c.partitionKey,
        });
      }
    } catch (err) {
      console.debug('PrivacyGuard cookie remove error:', c.name, err?.message);
    }
  }

  // Wait: to support restoring exact cookie values in Undo, fetch raw values before removing!
  if (deletedCount > 0) {
    if (redRemoved > 0) {
      await incrementStats({ redCookiesRemoved: redRemoved });
    }
    await appendTimeline({
      site,
      type: logType,
      detail: `${logType === 'auto_delete' ? 'Auto-deleted' : 'Deleted'} ${deletedCount} cookie(s)`,
      meta: { deletedCount, redRemoved },
    });
  }

  return { deletedCount, skippedProtected, removedSnapshots };
}

/**
 * Snapshot raw cookie values before deleting so Undo restores exact values.
 * @param {number} tabId
 * @param {"red"|"non_essential"|"selected"|"single"} mode
 * @param {Array<string>} [selectedKeys]
 * @returns {Promise<{deletedCount: number, site: string}>}
 */
export async function deleteCookiesForTab(tabId, mode, selectedKeys = []) {
  const report = await scanTab(tabId);
  if (!report) return { deletedCount: 0, site: '' };

  const selectedSet = new Set(selectedKeys);
  const targets = report.cookies.filter((c) => {
    const key = `${c.storeId}|${c.domain}|${c.path}|${c.name}`;
    if (mode === 'red') {
      return c.category === 'red' && !(!c.isThirdParty && isEssentialCookieName(c.name));
    }
    if (mode === 'non_essential') {
      return c.purpose !== 'essential' && !(!c.isThirdParty && isEssentialCookieName(c.name));
    }
    if (mode === 'selected' || mode === 'single') {
      return selectedSet.has(key);
    }
    return false;
  });

  if (targets.length === 0) return { deletedCount: 0, site: report.site };

  // Fetch raw cookies with values so Undo restores exact values
  const rawCookies = await gatherSiteCookies(
    report.origin || `https://${report.site}`,
    report.thirdPartyDomains.map((d) => d.domain)
  );
  const rawMap = new Map();
  for (const rc of rawCookies) {
    rawMap.set(`${rc.storeId}|${rc.domain}|${rc.path}|${rc.name}`, rc);
  }

  const undoSnapshots = [];
  let deletedCount = 0;
  let redRemoved = 0;

  for (const target of targets) {
    const k = `${target.storeId}|${target.domain}|${target.path}|${target.name}`;
    const raw = rawMap.get(k);
    const details = {
      url: buildCookieUrl(target),
      name: target.name,
      storeId: target.storeId || '0',
    };
    if (target.partitionKey) {
      details.partitionKey = target.partitionKey;
    }

    try {
      const removed = await chrome.cookies.remove(details);
      if (removed) {
        deletedCount++;
        if (target.category === 'red') redRemoved++;
        if (raw) {
          const snap = {
            url: details.url,
            name: raw.name,
            value: raw.value,
            path: raw.path,
            secure: raw.secure,
            httpOnly: raw.httpOnly,
            sameSite: raw.sameSite,
            storeId: raw.storeId,
          };
          if (!raw.hostOnly && raw.domain) snap.domain = raw.domain;
          if (!raw.session && raw.expirationDate) snap.expirationDate = raw.expirationDate;
          if (raw.partitionKey) snap.partitionKey = raw.partitionKey;
          undoSnapshots.push(snap);
        }
      }
    } catch (err) {
      console.debug('PrivacyGuard delete cookie failed:', target.name, err?.message);
    }
  }

  if (deletedCount > 0) {
    await saveUndoBatch(undoSnapshots);
    if (redRemoved > 0) {
      await incrementStats({ redCookiesRemoved: redRemoved });
    }
    await appendTimeline({
      site: report.site,
      type: 'manual_delete',
      detail: `Deleted ${deletedCount} cookie(s) (${mode})`,
      meta: { deletedCount, mode },
    });
    await scanTab(tabId);
  }

  return { deletedCount, site: report.site };
}

/**
 * Restore the last deleted batch of cookies within the Undo window using chrome.cookies.set.
 * @param {number} tabId
 * @returns {Promise<{restoredCount: number}>}
 */
export async function undoLastCookieDelete(tabId) {
  const snapshots = await popUndoBatch();
  if (!snapshots || snapshots.length === 0) return { restoredCount: 0 };

  let restoredCount = 0;
  for (const snap of snapshots) {
    try {
      const setRes = await chrome.cookies.set(snap);
      if (setRes) restoredCount++;
    } catch (err) {
      console.debug('PrivacyGuard undo cookie.set failed:', snap.name, err?.message);
    }
  }
  if (typeof tabId === 'number' && tabId >= 0) {
    await scanTab(tabId);
  }
  return { restoredCount };
}

/**
 * Auto-clean red, non-whitelisted cookies for a specific site URL (on tab close).
 * @param {string} url
 * @param {Array<string>} [thirdPartyDomains=[]]
 * @returns {Promise<number>}
 */
export async function autoCleanSiteRedCookies(url, thirdPartyDomains = []) {
  if (!isScannableUrl(url)) return 0;
  const settings = await getSettings();
  const hostname = extractHostname(url);
  const regDomain = getRegistrableDomain(hostname);

  if (settings.whitelist.includes(hostname) || settings.whitelist.includes(regDomain)) {
    return 0;
  }

  const rawCookies = await gatherSiteCookies(url, thirdPartyDomains);
  const trackers = await getTrackersMap();
  const cookieIndex = await getCookieDbIndex();
  const overrides = await getCookieOverrides();

  const redTargets = [];
  for (const c of rawCookies) {
    const classified = await classifyCookie(c, hostname, {
      isWhitelisted: false,
      overrides,
      trackers,
      cookieIndex,
    });
    if (
      classified.category === 'red' &&
      !classified.protected &&
      !(!classified.isThirdParty && isEssentialCookieName(classified.name))
    ) {
      redTargets.push(classified);
    }
  }

  if (redTargets.length === 0) return 0;
  const { deletedCount } = await deleteCookiesList(redTargets, hostname, 'auto_delete');
  return deletedCount;
}

/**
 * Auto-clean all red, non-whitelisted cookies across all domains (used on browser/window close).
 * @returns {Promise<number>}
 */
export async function autoCleanAllRedCookies() {
  const settings = await getSettings();
  const allCookies = await safeGetAllCookies({});
  const trackers = await getTrackersMap();
  const cookieIndex = await getCookieDbIndex();
  const overrides = await getCookieOverrides();

  const targets = [];
  for (const c of allCookies) {
    const host = String(c.domain || '').replace(/^\.+/, '').toLowerCase();
    const reg = getRegistrableDomain(host);
    if (settings.whitelist.includes(host) || settings.whitelist.includes(reg)) {
      continue;
    }
    const classified = await classifyCookie(c, host, {
      isWhitelisted: false,
      overrides,
      trackers,
      cookieIndex,
    });
    if (
      classified.category === 'red' &&
      !classified.protected &&
      !(!classified.isThirdParty && isEssentialCookieName(classified.name))
    ) {
      targets.push(classified);
    }
  }

  if (targets.length === 0) return 0;
  const { deletedCount } = await deleteCookiesList(targets, 'all-sites', 'auto_delete');
  return deletedCount;
}

/**
 * Handle live chrome.cookies.onChanged events.
 * @param {chrome.cookies.CookieChangeInfo} changeInfo
 */
export async function handleCookieChanged(changeInfo) {
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (!activeTab || !isScannableUrl(activeTab.url)) return;

    const activeReg = getRegistrableDomain(extractHostname(activeTab.url));
    const cookieReg = getRegistrableDomain(String(changeInfo.cookie.domain || '').replace(/^\.+/, ''));
    const state = await getTabState(activeTab.id);
    const hasTp = Object.keys(state.thirdPartyCounts || {}).some(
      (tp) => getRegistrableDomain(tp) === cookieReg
    );

    if (activeReg === cookieReg || hasTp) {
      scheduleTabScan(activeTab.id, 350);
    }
  } catch (err) {
    console.debug('PrivacyGuard handleCookieChanged skipped:', err?.message);
  }
}
