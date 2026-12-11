/**
 * @fileoverview Validated message router for content scripts and extension UI pages.
 * Strictly validates sender origin and message schemas.
 */

import { runOptionalListRefresh, syncAlarms } from './alarms.js';
import { analyzeWebsiteRisk } from './ai-analysis.js';
import { getRegistrableDomain } from './classifier.js';
import {
  deleteCookiesForTab,
  scanTab,
  scheduleTabScan,
  undoLastCookieDelete,
} from './cookies.js';
import { cancelAndDeleteDownload, keepPausedDownload } from './downloads.js';
import {
  auditKnownSitesPermissions,
  auditOriginPermissions,
  resetAllRiskyPermissions,
  resetOriginPermissions,
} from './permissions-audit.js';
import { syncTrackerBlockingRules } from './requests.js';
import {
  addPhishBypass,
  appendTimeline,
  clearAllData,
  deleteSiteFromHistory,
  getDownloadRecords,
  getSettings,
  getSiteHistory,
  getStats,
  getTabState,
  getTimeline,
  setCookieOverride,
  setLastUserGesture,
  setTabState,
  updateSettings,
} from './storage.js';

const EXTENSION_PREFIX = typeof chrome !== 'undefined' && chrome.runtime?.getURL ? chrome.runtime.getURL('') : '';

/**
 * Check if a message sender is an internal extension page (popup/dashboard/options/warning/onboarding).
 * @param {chrome.runtime.MessageSender} sender
 * @returns {boolean}
 */
function isExtensionPageSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  const senderUrl = sender.url || '';
  return Boolean(EXTENSION_PREFIX && senderUrl.startsWith(EXTENSION_PREFIX));
}

/**
 * Validate and apply telemetry signals reported by content scripts.
 * @param {chrome.runtime.MessageSender} sender
 * @param {Object} msg
 * @returns {Promise<{ok: boolean, consentConfig?: Object}>}
 */
async function handleContentSignal(sender, msg) {
  const tabId = sender.tab?.id;
  if (typeof tabId !== 'number' || tabId < 0) return { ok: false };

  const state = await getTabState(tabId);
  const payload = msg.payload && typeof msg.payload === 'object' ? msg.payload : {};

  if (typeof payload.hiddenIframes === 'number' && payload.hiddenIframes > 0) {
    state.hiddenIframes += Math.min(20, Math.floor(payload.hiddenIframes));
  }
  if (typeof payload.popupAttempts === 'number' && payload.popupAttempts > 0) {
    state.popupAttempts += Math.min(20, Math.floor(payload.popupAttempts));
  }
  if (typeof payload.clipboardEvents === 'number' && payload.clipboardEvents > 0) {
    state.clipboardEvents += Math.min(10, Math.floor(payload.clipboardEvents));
    await appendTimeline({
      site: state.site || 'unknown',
      type: 'hidden_behavior',
      detail: 'Clipboard write/modification detected during copy event',
    });
  }
  if (typeof payload.insecureForms === 'number' && payload.insecureForms > 0) {
    state.insecureForms += Math.min(20, Math.floor(payload.insecureForms));
  }
  if (Array.isArray(payload.permissionsRequested)) {
    const existing = new Set(state.permissionsRequested || []);
    for (const p of payload.permissionsRequested.slice(0, 10)) {
      if (typeof p === 'string' && p.length <= 40) existing.add(p);
    }
    state.permissionsRequested = [...existing];
  }
  if (payload.fingerprinting && typeof payload.fingerprinting === 'object') {
    state.fingerprinting = state.fingerprinting || {
      canvas: 0,
      webgl: 0,
      audio: 0,
      fonts: 0,
      webrtc: 0,
      screen: 0,
    };
    for (const key of ['canvas', 'webgl', 'audio', 'fonts', 'webrtc', 'screen']) {
      const val = payload.fingerprinting[key];
      if (typeof val === 'number' && val > 0) {
        state.fingerprinting[key] += Math.min(50, Math.floor(val));
      }
    }
  }
  if (payload.storage && typeof payload.storage === 'object') {
    state.storage = {
      localStorageKeys: Math.max(0, Number(payload.storage.localStorageKeys || 0)),
      sessionStorageKeys: Math.max(0, Number(payload.storage.sessionStorageKeys || 0)),
      indexedDbDatabases: Math.max(0, Number(payload.storage.indexedDbDatabases || 0)),
    };
  }

  await setTabState(tabId, state);
  scheduleTabScan(tabId, 450);
  return { ok: true };
}

/**
 * Route an incoming runtime message after verifying sender & schema.
 * @param {Object} message
 * @param {chrome.runtime.MessageSender} sender
 * @returns {Promise<any>}
 */
export async function routeMessage(message, sender) {
  if (!sender || sender.id !== chrome.runtime.id) {
    return { ok: false, error: 'Unauthorized sender' };
  }
  if (!message || typeof message !== 'object' || typeof message.type !== 'string') {
    return { ok: false, error: 'Invalid message schema' };
  }

  // Content-script allowed messages
  switch (message.type) {
    case 'PG_USER_GESTURE': {
      const tabId = sender.tab?.id;
      if (typeof tabId === 'number' && tabId >= 0) {
        await setLastUserGesture(tabId, Date.now());
      }
      return { ok: true };
    }
    case 'PG_CONTENT_SIGNAL':
      return handleContentSignal(sender, message);

    case 'PG_GET_CONSENT_CONFIG': {
      const settings = await getSettings();
      if (!settings.cookieBannerHelper) {
        return { enabled: false };
      }
      try {
        const res = await fetch(chrome.runtime.getURL('data/consent-selectors.json'));
        const selectors = res.ok ? await res.json() : null;
        return { enabled: true, selectors };
      } catch {
        return { enabled: false };
      }
    }
  }

  // All remaining messages require an internal extension UI sender
  if (!isExtensionPageSender(sender)) {
    return { ok: false, error: 'Forbidden for content scripts' };
  }

  switch (message.type) {
    case 'PG_GET_TAB_REPORT': {
      const tabId = Number(message.tabId);
      if (!Number.isInteger(tabId) || tabId < 0) {
        return { ok: false, error: 'Invalid tabId' };
      }
      const report = await scanTab(tabId);
      const settings = await getSettings();
      return { ok: true, report, settings };
    }

    case 'PG_DELETE_COOKIES': {
      const tabId = Number(message.tabId);
      const mode = String(message.mode || 'red');
      const selectedKeys = Array.isArray(message.selectedKeys) ? message.selectedKeys : [];
      const res = await deleteCookiesForTab(tabId, mode, selectedKeys);
      const report = await scanTab(tabId);
      return { ok: true, ...res, report };
    }

    case 'PG_UNDO_DELETE': {
      const tabId = Number(message.tabId);
      const res = await undoLastCookieDelete(tabId);
      const report = Number.isInteger(tabId) && tabId >= 0 ? await scanTab(tabId) : null;
      return { ok: true, ...res, report };
    }

    case 'PG_TOGGLE_WHITELIST': {
      const hostname = String(message.hostname || '').trim().toLowerCase();
      if (!hostname) return { ok: false, error: 'Missing hostname' };
      const reg = getRegistrableDomain(hostname);
      const settings = await getSettings();
      const set = new Set(settings.whitelist);
      const currentlyTrusted = set.has(hostname) || set.has(reg);
      if (currentlyTrusted) {
        set.delete(hostname);
        set.delete(reg);
      } else {
        set.add(hostname);
      }
      const next = await updateSettings({ whitelist: [...set] });
      await syncTrackerBlockingRules();
      const report = Number.isInteger(message.tabId) ? await scanTab(Number(message.tabId)) : null;
      return { ok: true, settings: next, report, isWhitelisted: !currentlyTrusted };
    }

    case 'PG_UNBLOCK_SITE': {
      const hostname = String(message.hostname || '').trim().toLowerCase();
      if (!hostname) return { ok: false, error: 'Missing hostname' };
      const settings = await getSettings();
      const set = new Set(settings.unblockedSites || []);
      if (set.has(hostname)) {
        set.delete(hostname);
      } else {
        set.add(hostname);
      }
      const next = await updateSettings({ unblockedSites: [...set] });
      await syncTrackerBlockingRules();
      const report = Number.isInteger(message.tabId) ? await scanTab(Number(message.tabId)) : null;
      return { ok: true, settings: next, report };
    }

    case 'PG_OVERRIDE_COOKIE': {
      const name = String(message.cookieName || '').trim();
      const category = message.category;
      if (!name || !['green', 'yellow', 'red'].includes(category)) {
        return { ok: false, error: 'Invalid cookie override' };
      }
      await setCookieOverride(name, category);
      const report = Number.isInteger(message.tabId) ? await scanTab(Number(message.tabId)) : null;
      return { ok: true, report };
    }

    case 'PG_RELOAD_TAB': {
      const tabId = Number(message.tabId);
      if (Number.isInteger(tabId) && tabId >= 0) {
        try {
          await chrome.tabs.reload(tabId);
          return { ok: true };
        } catch (err) {
          return { ok: false, error: err?.message };
        }
      }
      return { ok: false };
    }

    case 'PG_GET_SETTINGS': {
      const settings = await getSettings();
      return { ok: true, settings };
    }

    case 'PG_UPDATE_SETTINGS': {
      const patch = message.patch && typeof message.patch === 'object' ? message.patch : {};
      const next = await updateSettings(patch);
      await syncTrackerBlockingRules();
      await syncAlarms();
      return { ok: true, settings: next };
    }

    case 'PG_GET_DASHBOARD_DATA': {
      const [settings, timeline, siteHistory, downloads, stats] = await Promise.all([
        getSettings(),
        getTimeline(),
        getSiteHistory(),
        getDownloadRecords(),
        getStats(),
      ]);
      return { ok: true, settings, timeline, siteHistory, downloads, stats };
    }

    case 'PG_DELETE_SITE_HISTORY': {
      const site = String(message.site || '');
      if (site) await deleteSiteFromHistory(site);
      return { ok: true };
    }

    case 'PG_AUDIT_PERMISSIONS': {
      const extraOrigins = Array.isArray(message.extraOrigins) ? message.extraOrigins : [];
      const results = await auditKnownSitesPermissions(extraOrigins);
      return { ok: true, results };
    }

    case 'PG_RESET_PERMISSIONS': {
      const origin = String(message.origin || '');
      const res = await resetOriginPermissions(origin);
      return res;
    }

    case 'PG_RESET_ALL_PERMISSIONS': {
      const res = await resetAllRiskyPermissions();
      return { ok: true, ...res };
    }

    case 'PG_GET_DOWNLOAD_INFO': {
      const id = Number(message.downloadId);
      const records = await getDownloadRecords();
      const record = records.find((d) => d.id === id) || null;
      return { ok: true, record };
    }

    case 'PG_RESOLVE_DOWNLOAD': {
      const id = Number(message.downloadId);
      const action = message.action;
      if (action === 'keep') {
        return keepPausedDownload(id);
      }
      return cancelAndDeleteDownload(id);
    }

    case 'PG_BYPASS_PHISHING': {
      const host = String(message.hostname || '').trim().toLowerCase();
      if (host) {
        await addPhishBypass(host);
      }
      return { ok: true };
    }

    case 'PG_REFRESH_LISTS_NOW': {
      return runOptionalListRefresh(true);
    }

    case 'PG_CLEAR_ALL_DATA': {
      await clearAllData();
      await syncTrackerBlockingRules();
      await syncAlarms();
      return { ok: true };
    }

    case 'PG_AI_ANALYZE_SITE': {
      let report = message.report || null;
      if (!report && Number.isInteger(Number(message.tabId)) && Number(message.tabId) >= 0) {
        report = await scanTab(Number(message.tabId));
      }
      if (!report) {
        return { ok: false, error: 'No site report available' };
      }

      let permissionsAudit = null;
      let siteDownloads = [];
      try {
        const origin = report.origin || (report.site ? `https://${report.site}` : '');
        if (origin && typeof chrome !== 'undefined' && chrome.contentSettings) {
          permissionsAudit = await Promise.race([
            auditOriginPermissions(origin),
            new Promise((resolve) => setTimeout(() => resolve(null), 1500)),
          ]);
        }
        const allDl = await getDownloadRecords();
        if (Array.isArray(allDl) && report.site) {
          siteDownloads = allDl.filter((d) => d.sourceSite === report.site).slice(0, 20);
        }
      } catch {
        // Optional enrichment never blocks AI analysis
      }

      const analysis = await analyzeWebsiteRisk(report, {
        permissionsAudit,
        siteDownloads,
      });
      return { ok: true, analysis };
    }

    default:
      return { ok: false, error: `Unknown message type: ${message.type}` };
  }
}
