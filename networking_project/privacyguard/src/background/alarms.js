/**
 * @fileoverview Scheduled alarms for optional weekly offline-list refresh.
 * Default is strictly offline; network fetch occurs only when explicitly enabled.
 */

import { invalidateClassifierCache } from './classifier.js';
import { invalidateBadDomainsCache } from './phishing.js';
import { appendTimeline, getSettings, localSet } from './storage.js';

export const ALARM_LIST_REFRESH = 'pg_weekly_list_refresh';

/**
 * Sync Chrome alarms with current settings.
 * @returns {Promise<void>}
 */
export async function syncAlarms() {
  try {
    const settings = await getSettings();
    await chrome.alarms.clear(ALARM_LIST_REFRESH);
    if (settings.listUpdates === 'weekly') {
      await chrome.alarms.create(ALARM_LIST_REFRESH, {
        periodInMinutes: 60 * 24 * 7,
      });
    }
  } catch (err) {
    console.warn('PrivacyGuard syncAlarms failed:', err);
  }
}

/**
 * Fetch static JSON list from user-configured HTTPS URL when explicitly enabled.
 * Expects JSON shape `{ trackers?: Record<string, {company, category}>, badDomains?: string[] }`.
 * @param {boolean} [forceManual=false]
 * @returns {Promise<{ok: boolean, message: string}>}
 */
export async function runOptionalListRefresh(forceManual = false) {
  const settings = await getSettings();
  if (!forceManual && settings.listUpdates !== 'weekly') {
    return { ok: false, message: 'Weekly list updates are disabled.' };
  }
  const url = String(settings.listUpdateUrl || '').trim();
  if (!url) {
    return { ok: false, message: 'No list update URL configured.' };
  }
  let parsed;
  try {
    parsed = new URL(url);
    if (parsed.protocol !== 'https:') {
      return { ok: false, message: 'List update URL must use HTTPS.' };
    }
  } catch {
    return { ok: false, message: 'Invalid list update URL.' };
  }

  try {
    const res = await fetch(parsed.toString(), { cache: 'no-store' });
    if (!res.ok) {
      return { ok: false, message: `HTTP ${res.status}` };
    }
    const payload = await res.json();
    let updatedParts = 0;

    if (payload.trackers && typeof payload.trackers === 'object' && !Array.isArray(payload.trackers)) {
      await localSet({ pg_refreshed_trackers: payload.trackers });
      invalidateClassifierCache();
      updatedParts++;
    }
    if (Array.isArray(payload.badDomains)) {
      const clean = payload.badDomains
        .map((d) => String(d).trim().toLowerCase())
        .filter((d) => d && d.includes('.'))
        .slice(0, 50000);
      await localSet({ pg_refreshed_bad_domains: clean });
      invalidateBadDomainsCache();
      updatedParts++;
    }

    await appendTimeline({
      site: parsed.hostname,
      type: 'tracker_seen',
      detail: `Optional list refresh succeeded (${updatedParts} list(s) updated)`,
    });
    return { ok: true, message: `Updated ${updatedParts} list(s).` };
  } catch (err) {
    return { ok: false, message: err?.message || 'Fetch failed' };
  }
}

/**
 * Handle chrome.alarms.onAlarm.
 * @param {chrome.alarms.Alarm} alarm
 */
export async function handleAlarm(alarm) {
  if (alarm?.name === ALARM_LIST_REFRESH) {
    await runOptionalListRefresh(false);
  }
}
