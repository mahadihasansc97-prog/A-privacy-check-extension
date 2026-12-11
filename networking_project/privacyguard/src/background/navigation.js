/**
 * @fileoverview Redirect chain tracker and navigation lifecycle handler.
 */

import { getTrackersMap, lookupTrackerDomain } from './classifier.js';
import { isScannableUrl, scheduleTabScan } from './cookies.js';
import { assessUrlSafety, getBadDomainsSet, isHostnameInBadSet, maybeTriggerSiteWarning } from './phishing.js';
import {
  appendTimeline,
  createEmptyTabState,
  extractHostname,
  getSettings,
  getTabState,
  incrementStats,
  maskUrl,
  setTabState,
} from './storage.js';

/**
 * Handle webNavigation.onBeforeNavigate for main frames: reset chain and run early phishing check.
 * @param {chrome.webNavigation.WebNavigationParentedCallbackDetails} details
 */
export async function handleBeforeNavigate(details) {
  if (!details || details.frameId !== 0 || typeof details.tabId !== 'number' || details.tabId < 0) return;
  if (!isScannableUrl(details.url)) return;

  const settings = await getSettings();
  if (settings.phishingProtection) {
    const safety = await assessUrlSafety(details.url);
    if (safety.shouldWarn) {
      const redirected = await maybeTriggerSiteWarning(details.tabId, details.url, safety);
      if (redirected) {
        const host = extractHostname(details.url);
        await incrementStats({ warningsTriggered: 1 });
        await appendTimeline({
          site: host,
          type: 'warning',
          detail: safety.isBadDomain
            ? 'Blocked navigation to domain on bad-domains list'
            : `Warned on suspicious site (${safety.lookalikeOf || safety.heuristicFlags.join(', ')})`,
        });
        return;
      }
    }
  }

  // Start fresh tab state for new top-level navigation (unless it's just a fragment change)
  const masked = maskUrl(details.url);
  const fresh = createEmptyTabState(details.tabId, details.url);
  fresh.redirectChain = [masked];
  await setTabState(details.tabId, fresh);
}

/**
 * Track server/client redirects on webNavigation.onCommitted.
 * @param {chrome.webNavigation.WebNavigationTransitionCallbackDetails} details
 */
export async function handleNavCommitted(details) {
  if (!details || details.frameId !== 0 || typeof details.tabId !== 'number' || details.tabId < 0) return;
  if (!isScannableUrl(details.url)) return;

  const state = await getTabState(details.tabId);
  const masked = maskUrl(details.url);
  const qualifiers = details.transitionQualifiers || [];
  const isRedirect =
    qualifiers.includes('server_redirect') || qualifiers.includes('client_redirect');

  if (!Array.isArray(state.redirectChain) || state.redirectChain.length === 0) {
    state.redirectChain = [masked];
  } else if (isRedirect || state.redirectChain[state.redirectChain.length - 1] !== masked) {
    state.redirectChain.push(masked);
  }

  state.url = masked;
  state.site = extractHostname(details.url);
  try {
    state.origin = new URL(details.url).origin;
  } catch {
    state.origin = '';
  }

  // Flag chains > 3 hops or passing through known tracker/bad domain
  const trackers = await getTrackersMap();
  const badSet = await getBadDomainsSet();
  let passesTrackerOrBad = false;
  for (const hopUrl of state.redirectChain) {
    const hopHost = extractHostname(hopUrl);
    if (lookupTrackerDomain(hopHost, trackers) || isHostnameInBadSet(hopHost, badSet)) {
      passesTrackerOrBad = true;
      break;
    }
  }

  if ((state.redirectChain.length > 3 || passesTrackerOrBad) && !state.redirectFlagged) {
    state.redirectFlagged = true;
    await appendTimeline({
      site: state.site,
      type: 'redirect_flagged',
      detail: `Redirect chain (${state.redirectChain.length} hops): ${state.redirectChain
        .map((u) => extractHostname(u) || u)
        .join(' -> ')}`,
    });
  }

  await setTabState(details.tabId, state);
}

/**
 * Trigger debounced site scan on webNavigation.onCompleted.
 * @param {chrome.webNavigation.WebNavigationFramedCallbackDetails} details
 */
export async function handleNavCompleted(details) {
  if (!details || details.frameId !== 0 || typeof details.tabId !== 'number' || details.tabId < 0) return;
  if (!isScannableUrl(details.url)) return;
  scheduleTabScan(details.tabId, 200);
}
