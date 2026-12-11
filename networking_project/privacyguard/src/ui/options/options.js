import { applyTheme, loadLocale, translateDocument } from '../shared/i18n.js';
import { el, sendMessage, triggerLocalDownload } from '../shared/utils.js';

let currentSettings = null;

function showSaved() {
  const b = document.getElementById('savedBanner');
  b.classList.remove('hidden');
  setTimeout(() => b.classList.add('hidden'), 1800);
}

function renderWhitelist() {
  const ul = document.getElementById('whitelistItems');
  ul.textContent = '';
  for (const host of currentSettings.whitelist || []) {
    ul.appendChild(
      el('li', { className: 'whitelist-row' }, [
        el('span', { textContent: host }),
        el('button', {
          className: 'btn btn-sm',
          type: 'button',
          textContent: 'Remove',
          onClick: async () => {
            const nextList = currentSettings.whitelist.filter((h) => h !== host);
            await savePatch({ whitelist: nextList });
            renderWhitelist();
          },
        }),
      ])
    );
  }
}

async function savePatch(patch) {
  const res = await sendMessage({ type: 'PG_UPDATE_SETTINGS', patch });
  if (res.settings) {
    currentSettings = res.settings;
    showSaved();
  }
}

async function init() {
  const res = await sendMessage({ type: 'PG_GET_SETTINGS' });
  currentSettings = res.settings || {};
  await loadLocale(currentSettings.language || 'en');
  applyTheme(currentSettings.theme || 'system');
  translateDocument();

  document.getElementById('optLanguage').value = currentSettings.language || 'en';
  document.getElementById('optMode').value = currentSettings.mode || 'simple';
  document.getElementById('optTheme').value = currentSettings.theme || 'system';
  document.getElementById('optAutoClean').value = currentSettings.autoCleanRed || 'off';
  document.getElementById('optDownloadProtect').checked = Boolean(currentSettings.downloadProtection);
  document.getElementById('optTrackerBlock').checked = Boolean(currentSettings.blockKnownTrackers);
  document.getElementById('optPhishProtect').checked = Boolean(currentSettings.phishingProtection);
  document.getElementById('optCookieBanner').checked = Boolean(currentSettings.cookieBannerHelper);
  document.getElementById('optListUpdates').value = currentSettings.listUpdates || 'off';
  document.getElementById('optListUrl').value = currentSettings.listUpdateUrl || '';
  document.getElementById('optAiBackendUrl').value = currentSettings.aiBackendUrl || '';
  document.getElementById('optAiConsent').checked = Boolean(currentSettings.aiConsent);

  renderWhitelist();

  document.getElementById('optLanguage').addEventListener('change', async (e) => {
    await savePatch({ language: e.target.value });
    await loadLocale(e.target.value);
    translateDocument();
  });
  document.getElementById('optMode').addEventListener('change', (e) => savePatch({ mode: e.target.value }));
  document.getElementById('optTheme').addEventListener('change', (e) => {
    applyTheme(e.target.value);
    savePatch({ theme: e.target.value });
  });
  document.getElementById('optAutoClean').addEventListener('change', (e) => savePatch({ autoCleanRed: e.target.value }));
  document.getElementById('optDownloadProtect').addEventListener('change', (e) => savePatch({ downloadProtection: e.target.checked }));
  document.getElementById('optTrackerBlock').addEventListener('change', (e) => savePatch({ blockKnownTrackers: e.target.checked }));
  document.getElementById('optPhishProtect').addEventListener('change', (e) => savePatch({ phishingProtection: e.target.checked }));
  document.getElementById('optCookieBanner').addEventListener('change', (e) => savePatch({ cookieBannerHelper: e.target.checked }));
  document.getElementById('optListUpdates').addEventListener('change', (e) => savePatch({ listUpdates: e.target.value }));
  document.getElementById('optListUrl').addEventListener('change', (e) => savePatch({ listUpdateUrl: e.target.value.trim() }));
  document.getElementById('optAiBackendUrl').addEventListener('change', (e) => savePatch({ aiBackendUrl: e.target.value.trim() }));
  document.getElementById('optAiConsent').addEventListener('change', (e) => savePatch({ aiConsent: e.target.checked }));

  document.getElementById('refreshNowBtn').addEventListener('click', async () => {
    await savePatch({ listUpdateUrl: document.getElementById('optListUrl').value.trim() });
    const status = document.getElementById('refreshStatus');
    status.textContent = 'Refreshing...';
    const r = await sendMessage({ type: 'PG_REFRESH_LISTS_NOW' });
    status.textContent = r.message || (r.ok ? 'Updated' : 'Failed');
  });

  document.getElementById('addWhitelistBtn').addEventListener('click', async () => {
    const input = document.getElementById('whitelistInput');
    const raw = input.value.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (!raw) return;
    const next = [...new Set([...(currentSettings.whitelist || []), raw])];
    input.value = '';
    await savePatch({ whitelist: next });
    renderWhitelist();
  });

  document.getElementById('openDashBtn').addEventListener('click', () => {
    window.location.href = chrome.runtime.getURL('src/ui/dashboard/dashboard.html');
  });

  document.getElementById('exportJsonBtn').addEventListener('click', async () => {
    const data = await sendMessage({ type: 'PG_GET_DASHBOARD_DATA' });
    triggerLocalDownload('privacyguard-report.json', JSON.stringify(data, null, 2), 'application/json');
  });

  document.getElementById('exportCsvBtn').addEventListener('click', async () => {
    const data = await sendMessage({ type: 'PG_GET_DASHBOARD_DATA' });
    const rows = [['timestamp', 'site', 'type', 'detail']];
    for (const item of data.timeline || []) {
      rows.push([
        new Date(item.timestamp).toISOString(),
        item.site,
        item.type,
        `"${String(item.detail || '').replace(/"/g, '""')}"`,
      ]);
    }
    triggerLocalDownload('privacyguard-timeline.csv', rows.map((r) => r.join(',')).join('\n'), 'text/csv');
  });

  document.getElementById('clearAllBtn').addEventListener('click', async () => {
    if (!window.confirm('Delete all locally stored PrivacyGuard history, timeline, and settings?')) return;
    await sendMessage({ type: 'PG_CLEAR_ALL_DATA' });
    window.location.reload();
  });
}

init();
