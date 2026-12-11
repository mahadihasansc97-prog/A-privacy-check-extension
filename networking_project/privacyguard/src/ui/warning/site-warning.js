import { applyTheme, loadLocale, t, translateDocument } from '../shared/i18n.js';
import { createIcon } from '../shared/icons.js';
import { el, sendMessage } from '../shared/utils.js';

const params = new URLSearchParams(window.location.search);
const target = params.get('target') || '';
const fullUrl = params.get('fullUrl') || target;
const host = params.get('host') || '';
const isBadDomain = params.get('badDomain') === '1';
const lookalike = params.get('lookalike') || '';
const flags = (params.get('flags') || '').split(',').filter(Boolean);

async function init() {
  const settingsRes = await sendMessage({ type: 'PG_GET_SETTINGS' });
  const settings = settingsRes.settings || {};
  await loadLocale(settings.language || 'en');
  applyTheme(settings.theme || 'system');
  translateDocument();

  document.getElementById('warnIcon').appendChild(createIcon('alert', 30));
  document.getElementById('targetHost').textContent = target || host;

  const list = document.getElementById('reasonsList');
  if (isBadDomain) {
    list.appendChild(el('li', { textContent: t('warn_site_bad_domain') }));
  }
  if (lookalike) {
    list.appendChild(el('li', { textContent: t('warn_site_lookalike', [lookalike]) }));
  }
  for (const f of flags) {
    list.appendChild(el('li', { textContent: t('warn_site_heuristic', [f]) }));
  }

  document.getElementById('backBtn').addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = 'about:blank';
    }
  });

  document.getElementById('continueLink').addEventListener('click', async () => {
    await sendMessage({ type: 'PG_BYPASS_PHISHING', hostname: host });
    if (fullUrl && (fullUrl.startsWith('http://') || fullUrl.startsWith('https://'))) {
      window.location.href = fullUrl;
    }
  });
}

init();
