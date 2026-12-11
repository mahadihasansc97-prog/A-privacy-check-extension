/**
 * @fileoverview Download monitor and risky-download protection for PrivacyGuard.
 * Note: Chrome's built-in Safe Browsing remains active alongside this monitor.
 */

import { scheduleTabScan } from './cookies.js';
import { getBadDomainsSet, isHostnameInBadSet } from './phishing.js';
import {
  appendTimeline,
  extractHostname,
  getDownloadRecords,
  getLastUserGesture,
  getSettings,
  getTabState,
  incrementStats,
  maskUrl,
  saveDownloadRecord,
  setTabState,
} from './storage.js';

let riskyExtCache = null;

/**
 * Load bundled risky-extensions.json.
 * @returns {Promise<{extensions: Array<string>, mimeTypes: Object, safeMimesForExecCheck: Array<string>}>}
 */
export async function getRiskyExtensionsConfig() {
  if (riskyExtCache) return riskyExtCache;
  try {
    if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
      const res = await fetch(chrome.runtime.getURL('data/risky-extensions.json'));
      if (res.ok) {
        riskyExtCache = await res.json();
        return riskyExtCache;
      }
    } else {
      const fs = await import('node:fs');
      const path = await import('node:path');
      const url = await import('node:url');
      const dir = path.dirname(url.fileURLToPath(import.meta.url));
      riskyExtCache = JSON.parse(
        fs.readFileSync(path.resolve(dir, '../../data/risky-extensions.json'), 'utf8')
      );
      return riskyExtCache;
    }
  } catch (err) {
    console.warn('PrivacyGuard failed to load risky-extensions.json:', err);
  }
  riskyExtCache = {
    extensions: ['.exe', '.msi', '.bat', '.cmd', '.scr', '.ps1', '.vbs', '.js', '.jar', '.apk', '.dmg', '.pkg', '.iso', '.lnk', '.hta'],
    mimeTypes: {},
    safeMimesForExecCheck: ['image/png', 'image/jpeg', 'application/pdf', 'text/plain'],
  };
  return riskyExtCache;
}

/**
 * Extract filename from a DownloadItem (falling back to URL path).
 * @param {Object} item
 * @returns {string}
 */
export function resolveDownloadFilename(item) {
  const raw = item.filename || '';
  if (raw) {
    const parts = raw.split(/[/\\]/);
    return parts[parts.length - 1] || raw;
  }
  const targetUrl = item.finalUrl || item.url || '';
  try {
    const pathname = new URL(targetUrl).pathname;
    const seg = pathname.split('/').filter(Boolean).pop();
    return seg || 'download';
  } catch {
    return 'download';
  }
}

/**
 * Evaluate whether a download is risky and return plain-language reasons.
 * @param {Object} item
 * @param {Object} context
 * @param {boolean} context.noRecentGesture
 * @param {boolean} context.longRedirectChain
 * @param {boolean} context.isBadHost
 * @returns {Promise<{risky: boolean, autoCancel: boolean, reasons: Array<string>}>}
 */
export async function assessDownloadRisk(item, context = {}) {
  const config = await getRiskyExtensionsConfig();
  const filename = resolveDownloadFilename(item).toLowerCase();
  const mime = String(item.mime || '').toLowerCase();
  const reasons = [];
  let autoCancel = false;

  if (context.isBadHost) {
    autoCancel = true;
    reasons.push('Download host matched the offline malware/phishing list.');
  }

  const matchedExt = (config.extensions || []).find((ext) => filename.endsWith(ext));
  if (matchedExt) {
    reasons.push(`Executable or script file type (${matchedExt}).`);
  }

  // Double extension check (e.g. invoice.pdf.exe, photo.jpg.js)
  const segments = filename.split('.').filter(Boolean);
  if (segments.length >= 3 && matchedExt) {
    const prevExt = `.${segments[segments.length - 2]}`;
    const docExts = new Set(['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.jpg', '.jpeg', '.png', '.txt', '.zip']);
    if (docExts.has(prevExt)) {
      reasons.push(`Disguised double extension (${prevExt}${matchedExt}).`);
    }
  }

  // MIME mismatch check
  if (matchedExt && mime && (config.safeMimesForExecCheck || []).includes(mime)) {
    reasons.push(`MIME type mismatch (claimed "${mime}" for ${matchedExt} file).`);
  }

  if (context.noRecentGesture) {
    reasons.push('Started automatically without a recent click or tap from you.');
  }

  if (context.longRedirectChain) {
    reasons.push('Originating page passed through a long redirect chain.');
  }

  return {
    risky: reasons.length > 0,
    autoCancel,
    reasons,
  };
}

/**
 * Handle chrome.downloads.onCreated event.
 * @param {chrome.downloads.DownloadItem} item
 */
export async function handleDownloadCreated(item) {
  if (!item || typeof item.id !== 'number') return;

  const settings = await getSettings();
  const targetUrl = item.finalUrl || item.url || '';
  const downloadHost = extractHostname(targetUrl);
  const referrerHost = extractHostname(item.referrer || '');
  const filename = resolveDownloadFilename(item);

  // Determine source tab & recent user gesture
  let activeTabId = -1;
  let longRedirectChain = false;
  let noRecentGesture = false;
  let sourceSite = referrerHost || downloadHost;

  try {
    const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (activeTab && typeof activeTab.id === 'number') {
      activeTabId = activeTab.id;
      const state = await getTabState(activeTabId);
      if (state.site) sourceSite = referrerHost || state.site;
      longRedirectChain = Array.isArray(state.redirectChain) && state.redirectChain.length > 3;
      const lastGesture = await getLastUserGesture(activeTabId);
      // Only flag noRecentGesture if we have seen page load / gesture tracking or it's an external URL
      noRecentGesture = !lastGesture || Date.now() - lastGesture > 5000;
    }
  } catch {
    // Ignore tab query failure
  }

  // Ignore blob:/data: user-triggered local exports from our own extension pages
  if (targetUrl.startsWith('blob:chrome-extension://') || targetUrl.startsWith(chrome.runtime.getURL(''))) {
    return;
  }

  const badSet = await getBadDomainsSet();
  const isBadHost = isHostnameInBadSet(downloadHost, badSet) || isHostnameInBadSet(referrerHost, badSet);

  const assessment = await assessDownloadRisk(item, {
    noRecentGesture,
    longRedirectChain,
    isBadHost,
  });

  const record = {
    id: item.id,
    url: maskUrl(item.url || ''),
    finalUrl: maskUrl(item.finalUrl || item.url || ''),
    referrer: maskUrl(item.referrer || ''),
    sourceSite,
    filename,
    mime: item.mime || '',
    fileSize: item.fileSize || 0,
    timestamp: Date.now(),
    risky: assessment.risky,
    reasons: assessment.reasons,
    status: assessment.risky ? 'paused' : 'safe',
  };

  if (activeTabId >= 0) {
    const state = await getTabState(activeTabId);
    state.downloads = state.downloads || [];
    state.downloads.push({
      id: item.id,
      riskyNoGesture: Boolean(assessment.risky && noRecentGesture),
    });
    await setTabState(activeTabId, state);
    scheduleTabScan(activeTabId, 200);
  }

  if (settings.downloadProtection && assessment.autoCancel) {
    record.status = 'cancelled';
    await saveDownloadRecord(record);
    try {
      await chrome.downloads.cancel(item.id);
      await chrome.downloads.erase({ id: item.id });
    } catch (err) {
      console.debug('PrivacyGuard auto-cancel download error:', err?.message);
    }
    await incrementStats({ warningsTriggered: 1 });
    await appendTimeline({
      site: sourceSite,
      type: 'warning',
      detail: `Auto-cancelled download "${filename}" from known bad host`,
    });
    try {
      await chrome.notifications.create(`pg-dl-cancel-${item.id}`, {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon-48.png'),
        title: 'PrivacyGuard',
        message: `Blocked malicious download: ${filename}`,
      });
    } catch {
      // Notifications optional
    }
    return;
  }

  if (settings.downloadProtection && assessment.risky) {
    try {
      await chrome.downloads.pause(item.id);
    } catch (err) {
      console.debug('PrivacyGuard downloads.pause failed:', err?.message);
    }
    await saveDownloadRecord(record);
    await incrementStats({ warningsTriggered: 1 });
    await appendTimeline({
      site: sourceSite,
      type: 'download',
      detail: `Paused risky download "${filename}": ${assessment.reasons[0] || ''}`,
    });

    const warnUrl = chrome.runtime.getURL(`src/ui/warning/download-warning.html?id=${item.id}`);
    try {
      await chrome.windows.create({
        url: warnUrl,
        type: 'popup',
        width: 440,
        height: 460,
        focused: true,
      });
    } catch (err) {
      console.warn('PrivacyGuard failed to open download warning window:', err);
    }
    return;
  }

  await saveDownloadRecord(record);
  await appendTimeline({
    site: sourceSite,
    type: 'download',
    detail: `Download started: ${filename}`,
  });
}

/**
 * Resume a paused download after user explicitly chooses "Keep file".
 * @param {number} downloadId
 * @returns {Promise<{ok: boolean}>}
 */
export async function keepPausedDownload(downloadId) {
  try {
    await chrome.downloads.resume(downloadId);
    const records = await getDownloadRecords();
    const rec = records.find((d) => d.id === downloadId);
    if (rec) {
      rec.status = 'kept';
      await saveDownloadRecord(rec);
      await appendTimeline({
        site: rec.sourceSite,
        type: 'download',
        detail: `User chose to keep download "${rec.filename}"`,
      });
    }
    return { ok: true };
  } catch (err) {
    console.warn('PrivacyGuard keepPausedDownload failed:', err);
    return { ok: false, error: err?.message };
  }
}

/**
 * Cancel and remove a paused download after user chooses "Cancel and delete".
 * @param {number} downloadId
 * @returns {Promise<{ok: boolean}>}
 */
export async function cancelAndDeleteDownload(downloadId) {
  try {
    await chrome.downloads.cancel(downloadId).catch(() => {});
    await chrome.downloads.removeFile(downloadId).catch(() => {});
    await chrome.downloads.erase({ id: downloadId }).catch(() => {});
    const records = await getDownloadRecords();
    const rec = records.find((d) => d.id === downloadId);
    if (rec) {
      rec.status = 'cancelled';
      await saveDownloadRecord(rec);
      await appendTimeline({
        site: rec.sourceSite,
        type: 'download',
        detail: `User cancelled and deleted risky download "${rec.filename}"`,
      });
    }
    return { ok: true };
  } catch (err) {
    console.warn('PrivacyGuard cancelAndDeleteDownload failed:', err);
    return { ok: false, error: err?.message };
  }
}
