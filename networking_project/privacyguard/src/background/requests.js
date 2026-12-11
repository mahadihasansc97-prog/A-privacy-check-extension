/**
 * @fileoverview Observe-only third-party request observer and optional
 * declarativeNetRequest tracker blocking controller.
 */

import { getRegistrableDomain, getTrackersMap, lookupTrackerDomain } from './classifier.js';
import { scheduleTabScan } from './cookies.js';
import {
  appendTimeline,
  extractHostname,
  getSettings,
  getTabState,
  incrementStats,
  setTabState,
} from './storage.js';

// In-memory batch buffer flushed to session state to avoid excessive storage writes per request
const pendingByTab = new Map();
let flushTimer = null;

/**
 * Flush buffered third-party domain counts into chrome.storage.session.
 */
async function flushPendingRequests() {
  flushTimer = null;
  if (pendingByTab.size === 0) return;

  const entries = [...pendingByTab.entries()];
  pendingByTab.clear();
  const trackers = await getTrackersMap();

  for (const [tabId, domainCounts] of entries) {
    try {
      const state = await getTabState(tabId);
      if (!state.site) continue;
      state.thirdPartyCounts = state.thirdPartyCounts || {};

      let newCompanies = 0;
      for (const [domain, count] of Object.entries(domainCounts)) {
        const hit = lookupTrackerDomain(domain, trackers);
        const prev = state.thirdPartyCounts[domain];
        if (!prev) {
          state.thirdPartyCounts[domain] = {
            company: hit?.company || null,
            category: hit?.category || 'third_party',
            count,
          };
          if (hit?.company) {
            newCompanies++;
            await incrementStats({ trackerSeen: 1, company: hit.company });
          }
        } else {
          prev.count += count;
        }
      }

      await setTabState(tabId, state);
      if (newCompanies > 0) {
        await appendTimeline({
          site: state.site,
          type: 'tracker_seen',
          detail: `Observed ${newCompanies} new tracker domain(s)`,
        });
      }
      scheduleTabScan(tabId, 600);
    } catch (err) {
      console.debug('PrivacyGuard flushPendingRequests error:', err?.message);
    }
  }
}

/**
 * Record a third-party request observed via webRequest.
 * @param {chrome.webRequest.WebRequestBodyDetails|chrome.webRequest.WebResponseHeadersDetails} details
 */
export function handleWebRequestObserved(details) {
  if (!details || typeof details.tabId !== 'number' || details.tabId < 0) return;
  if (details.type === 'main_frame') return;
  const reqHost = extractHostname(details.url);
  if (!reqHost) return;

  const initiatorUrl = details.initiator || details.documentUrl || '';
  const initHost = extractHostname(initiatorUrl);
  if (!initHost) return;

  const reqReg = getRegistrableDomain(reqHost);
  const initReg = getRegistrableDomain(initHost);
  if (!reqReg || !initReg || reqReg === initReg) return;

  let tabMap = pendingByTab.get(details.tabId);
  if (!tabMap) {
    tabMap = {};
    pendingByTab.set(details.tabId, tabMap);
  }
  tabMap[reqHost] = (tabMap[reqHost] || 0) + 1;

  if (!flushTimer) {
    flushTimer = setTimeout(() => {
      flushPendingRequests().catch((err) => console.debug('PrivacyGuard flush err:', err));
    }, 400);
  }
}

/**
 * Sync declarativeNetRequest tracker ruleset and per-site allow rules with current settings.
 * @returns {Promise<void>}
 */
export async function syncTrackerBlockingRules() {
  try {
    const settings = await getSettings();
    const enabled = Boolean(settings.blockKnownTrackers);

    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: enabled ? ['tracker_rules'] : [],
      disableRulesetIds: enabled ? [] : ['tracker_rules'],
    });

    const existingDynamic = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existingDynamic.map((r) => r.id);

    const allowDomains = [...new Set([...(settings.whitelist || []), ...(settings.unblockedSites || [])])]
      .map((d) => String(d).trim().toLowerCase())
      .filter((d) => /^[a-z0-9.-]+$/.test(d))
      .slice(0, 200);

    const addRules =
      enabled && allowDomains.length > 0
        ? [
            {
              id: 900001,
              priority: 100,
              action: { type: 'allowAllRequests' },
              condition: {
                initiatorDomains: allowDomains,
                resourceTypes: ['main_frame', 'sub_frame'],
              },
            },
            {
              id: 900002,
              priority: 100,
              action: { type: 'allow' },
              condition: {
                initiatorDomains: allowDomains,
                resourceTypes: ['script', 'xmlhttprequest', 'image', 'sub_frame', 'ping'],
              },
            },
          ]
        : [];

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules,
    });
  } catch (err) {
    console.warn('PrivacyGuard syncTrackerBlockingRules failed:', err);
  }
}

/**
 * Record blocked tracker statistics when declarativeNetRequest feedback fires (if available).
 * @param {chrome.declarativeNetRequest.MatchedRuleInfoDebug} info
 */
export async function handleDnrRuleMatched(info) {
  try {
    if (info?.rule?.rulesetId === 'tracker_rules') {
      await incrementStats({ trackerBlocked: 1 });
    }
  } catch {
    // Ignore feedback error
  }
}
