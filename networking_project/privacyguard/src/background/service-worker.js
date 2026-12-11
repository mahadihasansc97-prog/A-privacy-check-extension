/**
 * @fileoverview MV3 service worker entry point for PrivacyGuard.
 * All event listeners are registered synchronously at top level.
 */

import { handleAlarm, syncAlarms } from './alarms.js';
import {
  autoCleanAllRedCookies,
  autoCleanSiteRedCookies,
  handleCookieChanged,
  scheduleTabScan,
} from './cookies.js';
import { handleDownloadCreated } from './downloads.js';
import { routeMessage } from './messaging.js';
import { handleBeforeNavigate, handleNavCommitted, handleNavCompleted } from './navigation.js';
import { handleDnrRuleMatched, handleWebRequestObserved, syncTrackerBlockingRules } from './requests.js';
import { clearTabState, getSettings, getTabState } from './storage.js';

// 1. Install & startup lifecycle
chrome.runtime.onInstalled.addListener(async (details) => {
  try {
    const settings = await getSettings();
    await syncTrackerBlockingRules();
    await syncAlarms();

    if (details.reason === 'install' && !settings.onboardingDone) {
      await chrome.tabs.create({
        url: chrome.runtime.getURL('src/ui/onboarding/onboarding.html'),
      });
    }
  } catch (err) {
    console.warn('PrivacyGuard onInstalled error:', err);
  }
});

chrome.runtime.onStartup.addListener(async () => {
  try {
    await syncTrackerBlockingRules();
    await syncAlarms();
  } catch (err) {
    console.warn('PrivacyGuard onStartup error:', err);
  }
});

// 2. Tab activation and cleanup
chrome.tabs.onActivated.addListener(({ tabId }) => {
  scheduleTabScan(tabId, 150);
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  try {
    const settings = await getSettings();
    const state = await getTabState(tabId);
    if (settings.autoCleanRed === 'onTabClose' && state?.url) {
      await autoCleanSiteRedCookies(state.url, Object.keys(state.thirdPartyCounts || {}));
    }
  } catch (err) {
    console.debug('PrivacyGuard onRemoved cleanup error:', err?.message);
  } finally {
    await clearTabState(tabId);
  }
});

chrome.windows.onRemoved.addListener(async () => {
  try {
    const remaining = await chrome.windows.getAll();
    if (remaining.length === 0) {
      const settings = await getSettings();
      if (settings.autoCleanRed === 'onBrowserClose') {
        await autoCleanAllRedCookies();
      }
    }
  } catch (err) {
    console.debug('PrivacyGuard windows.onRemoved error:', err?.message);
  }
});

// 3. Live cookie changes
chrome.cookies.onChanged.addListener((changeInfo) => {
  handleCookieChanged(changeInfo);
});

// 4. Observe-only third-party network requests
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    handleWebRequestObserved(details);
  },
  { urls: ['<all_urls>'] }
);

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    handleWebRequestObserved(details);
  },
  { urls: ['<all_urls>'] }
);

if (chrome.declarativeNetRequest?.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    handleDnrRuleMatched(info);
  });
}

// 5. Navigation & redirect chain tracking
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  handleBeforeNavigate(details);
});

chrome.webNavigation.onCommitted.addListener((details) => {
  handleNavCommitted(details);
});

chrome.webNavigation.onCompleted.addListener((details) => {
  handleNavCompleted(details);
});

// 6. Download monitor
chrome.downloads.onCreated.addListener((item) => {
  handleDownloadCreated(item);
});

// 7. Scheduled alarms
chrome.alarms.onAlarm.addListener((alarm) => {
  handleAlarm(alarm);
});

// 8. Message router
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  routeMessage(message, sender)
    .then((result) => sendResponse(result))
    .catch((err) => {
      console.warn('PrivacyGuard message handler error:', err);
      sendResponse({ ok: false, error: err?.message || 'Internal error' });
    });
  return true; // Keep message channel open for async response
});
