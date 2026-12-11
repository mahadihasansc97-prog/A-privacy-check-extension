import { applyTheme, loadLocale, translateDocument } from '../shared/i18n.js';
import { createIcon } from '../shared/icons.js';
import { el, sendMessage } from '../shared/utils.js';

const params = new URLSearchParams(window.location.search);
const downloadId = Number(params.get('id'));

async function init() {
  const settingsRes = await sendMessage({ type: 'PG_GET_SETTINGS' });
  const settings = settingsRes.settings || {};
  await loadLocale(settings.language || 'en');
  applyTheme(settings.theme || 'system');
  translateDocument();

  document.getElementById('fileIcon').appendChild(createIcon('download', 22));

  const infoRes = await sendMessage({ type: 'PG_GET_DOWNLOAD_INFO', downloadId });
  const rec = infoRes.record;
  if (rec) {
    document.getElementById('fileName').textContent = rec.filename || 'unknown';
    document.getElementById('sourceSite').textContent = rec.sourceSite || rec.url || 'unknown';
    document.getElementById('subSite').textContent = rec.sourceSite || '';
    const list = document.getElementById('reasonsList');
    const reasons = Array.isArray(rec.reasons) && rec.reasons.length ? rec.reasons : ['Flagged as potentially risky executable or unexpected download.'];
    reasons.forEach((r) => list.appendChild(el('li', { textContent: r })));
  }

  document.getElementById('cancelBtn').addEventListener('click', async () => {
    await sendMessage({ type: 'PG_RESOLVE_DOWNLOAD', downloadId, action: 'cancel' });
    window.close();
  });

  document.getElementById('keepBtn').addEventListener('click', async () => {
    await sendMessage({ type: 'PG_RESOLVE_DOWNLOAD', downloadId, action: 'keep' });
    window.close();
  });
}

init();
