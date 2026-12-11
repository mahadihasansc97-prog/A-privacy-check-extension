/**
 * @fileoverview Site permission audit using chrome.contentSettings.
 * Honest Chrome API note: chrome.contentSettings cannot globally enumerate all
 * origins with modified permissions; it requires querying known/visited origins.
 */

import { getSiteHistory } from './storage.js';

const AUDITED_TYPES = [
  { key: 'camera', label: 'Camera', riskyValues: ['allow'] },
  { key: 'microphone', label: 'Microphone', riskyValues: ['allow'] },
  { key: 'location', label: 'Location', riskyValues: ['allow'] },
  { key: 'notifications', label: 'Notifications', riskyValues: ['allow'] },
  { key: 'popups', label: 'Pop-ups', riskyValues: ['allow'] },
  { key: 'automaticDownloads', label: 'Auto Downloads', riskyValues: ['allow'] },
];

/**
 * Query chrome.contentSettings for a single origin URL.
 * @param {string} originUrl
 * @returns {Promise<{origin: string, permissions: Object<string, string>, hasNonDefault: boolean, unsupported: Array<string>}>}
 */
export async function auditOriginPermissions(originUrl) {
  const permissions = {};
  const unsupported = [];
  let hasNonDefault = false;

  // Clipboard is not exposed via chrome.contentSettings in MV3; report honestly
  unsupported.push('clipboard');

  for (const item of AUDITED_TYPES) {
    const api = chrome.contentSettings?.[item.key];
    if (!api || typeof api.get !== 'function') {
      unsupported.push(item.key);
      continue;
    }
    try {
      const res = await new Promise((resolve) => {
        api.get({ primaryUrl: originUrl }, (details) => {
          if (chrome.runtime.lastError) {
            resolve({ setting: 'default' });
          } else {
            resolve(details || { setting: 'default' });
          }
        });
      });
      const setting = res.setting || 'default';
      permissions[item.key] = setting;
      if (item.riskyValues.includes(setting)) {
        hasNonDefault = true;
      }
    } catch {
      permissions[item.key] = 'unavailable';
    }
  }

  return { origin: originUrl, permissions, hasNonDefault, unsupported };
}

/**
 * Audit all sites in local site history plus any extra origins requested.
 * @param {Array<string>} [extraOrigins=[]]
 * @returns {Promise<Array<Object>>}
 */
export async function auditKnownSitesPermissions(extraOrigins = []) {
  const history = await getSiteHistory();
  const originSet = new Set();

  for (const entry of Object.values(history)) {
    if (entry.origin && entry.origin.startsWith('http')) {
      originSet.add(entry.origin);
    } else if (entry.site) {
      originSet.add(`https://${entry.site}`);
    }
  }
  for (const raw of extraOrigins) {
    if (!raw) continue;
    try {
      const normalized = raw.startsWith('http') ? new URL(raw).origin : new URL(`https://${raw}`).origin;
      originSet.add(normalized);
    } catch {
      // Ignore invalid input
    }
  }

  const results = [];
  for (const origin of [...originSet].slice(0, 100)) {
    const audit = await auditOriginPermissions(origin);
    results.push(audit);
  }
  return results.sort((a, b) => Number(b.hasNonDefault) - Number(a.hasNonDefault));
}

/**
 * Reset a specific origin's non-default contentSettings permissions back to ask/block.
 * Note: chrome.contentSettings.set applies pattern-level overrides; clear() resets all rules set by this extension.
 * @param {string} originUrl
 * @returns {Promise<{ok: boolean}>}
 */
export async function resetOriginPermissions(originUrl) {
  let pattern = '';
  try {
    const parsed = new URL(originUrl);
    pattern = `${parsed.protocol}//${parsed.hostname}/*`;
  } catch {
    return { ok: false };
  }

  for (const item of AUDITED_TYPES) {
    const api = chrome.contentSettings?.[item.key];
    if (!api || typeof api.set !== 'function') continue;
    const resetSetting = item.key === 'popups' ? 'block' : 'ask';
    try {
      await new Promise((resolve) => {
        api.set({ primaryPattern: pattern, setting: resetSetting }, () => resolve());
      });
    } catch (err) {
      console.debug('PrivacyGuard resetOriginPermissions error:', item.key, err?.message);
    }
  }
  return { ok: true };
}

/**
 * Reset risky permissions for all audited sites that currently have 'allow'.
 * @returns {Promise<{resetCount: number}>}
 */
export async function resetAllRiskyPermissions() {
  const audited = await auditKnownSitesPermissions();
  let resetCount = 0;
  for (const entry of audited) {
    if (entry.hasNonDefault) {
      const res = await resetOriginPermissions(entry.origin);
      if (res.ok) resetCount++;
    }
  }
  return { resetCount };
}
