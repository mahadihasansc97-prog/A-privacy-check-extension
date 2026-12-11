import { applyTheme, loadLocale, t, translateDocument } from '../shared/i18n.js';
import { createIcon } from '../shared/icons.js';
import { renderStructuredAiReport } from '../shared/ai-report-view.js';
import { analyzeWebsiteRisk } from '../../background/ai-analysis.js';
import { el, formatCookieLifetime, sendMessage } from '../shared/utils.js';

let currentTabId = -1;
let currentReport = null;
let currentSettings = null;
let currentAiAnalysis = null;
let isAnalyzingAi = false;
let showRawCookiesInSimple = false;
let categoryFilter = null; // null | 'green' | 'yellow' | 'red'
const selectedCookies = new Set();
let pendingDeleteAction = null;
let undoTimer = null;

const CIRCUMFERENCE = 2 * Math.PI * 33; // ~207.35

function setVisible(id, visible) {
  document.getElementById(id)?.classList.toggle('hidden', !visible);
}

function getCookieKey(c) {
  return `${c.storeId}|${c.domain}|${c.path}|${c.name}`;
}

function updateLangButtons(lang) {
  document.getElementById('langBnBtn').setAttribute('aria-pressed', String(lang === 'bn'));
  document.getElementById('langEnBtn').setAttribute('aria-pressed', String(lang !== 'bn'));
}

function updateModeButtons(mode) {
  document.getElementById('modeSimpleBtn').setAttribute('aria-pressed', String(mode !== 'expert'));
  document.getElementById('modeExpertBtn').setAttribute('aria-pressed', String(mode === 'expert'));
}

function renderScoreCard(report, settings) {
  const ring = document.getElementById('gaugeRing');
  const score = report.score ?? 100;
  const offset = CIRCUMFERENCE * (1 - score / 100);
  ring.setAttribute('stroke-dasharray', CIRCUMFERENCE.toFixed(1));
  ring.setAttribute('stroke-dashoffset', offset.toFixed(1));

  const colorMap = {
    safe: 'var(--green)',
    caution: 'var(--yellow)',
    risky: 'var(--red)',
  };
  ring.style.stroke = colorMap[report.verdict] || 'var(--primary)';
  document.getElementById('scoreValue').textContent = String(score);

  const badge = document.getElementById('verdictBadge');
  badge.className = `verdict-pill verdict-${report.verdict}`;
  const symbol = report.verdict === 'safe' ? '✓' : report.verdict === 'caution' ? '!' : '✕';
  badge.textContent = `${symbol} ${t(`verdict_${report.verdict}`)}`;

  document.getElementById('verdictLine').textContent = t(`verdict_line_${report.verdict}`);

  const chipsWrap = document.getElementById('scoreReasons');
  chipsWrap.textContent = '';
  for (const r of report.scoreReasons || []) {
    chipsWrap.appendChild(el('span', { className: 'chip', textContent: t(r.key, r.params || []) }));
  }

  const showUnblock = Boolean(settings.blockKnownTrackers);
  const unblockBtn = document.getElementById('unblockSiteBtn');
  setVisible('unblockSiteBtn', showUnblock);
  if (showUnblock) {
    unblockBtn.textContent = report.trackerUnblocked
      ? (settings.language === 'bn' ? 'সাইটটি আনব্লক করা হয়েছে (পুনরায় ব্লক করুন)' : 'Unblocked on this site (re-enable blocking)')
      : t('btn_unblock_site');
  }
}

function renderActivityList(report, isExpert) {
  const knownCompanies = new Set(
    (report.thirdPartyDomains || []).filter((d) => d.company).map((d) => d.company)
  );
  const watchingPill = document.getElementById('watchingPill');
  watchingPill.textContent =
    knownCompanies.size > 0
      ? t('companies_watching', [knownCompanies.size])
      : t('no_companies_watching');

  const list = document.getElementById('activityList');
  list.textContent = '';

  const addRow = (iconName, title, desc, expertDetail = '') => {
    const body = el('div', {}, [
      el('strong', { textContent: title }),
      el('div', { className: 'muted', textContent: desc }),
    ]);
    if (isExpert && expertDetail) {
      body.appendChild(el('div', { className: 'activity-expert', textContent: expertDetail }));
    }
    list.appendChild(el('div', { className: 'activity-item' }, [createIcon(iconName, 16), body]));
  };

  if ((report.thirdPartyDomains || []).length > 0) {
    const expertStr = report.thirdPartyDomains
      .slice(0, 10)
      .map((d) => `${d.domain}${d.company ? ` (${d.company})` : ''} ×${d.requestCount}`)
      .join(', ');
    addRow(
      'globe',
      t('activity_trackers'),
      t('activity_trackers_desc', [report.thirdPartyDomains.length, knownCompanies.size]),
      expertStr
    );
  }

  if (report.hiddenIframes > 0) {
    addRow('eye', t('activity_hidden_frames'), t('activity_hidden_frames_desc', [report.hiddenIframes]));
  }

  if (report.popupAttempts > 0) {
    addRow('alert', t('activity_popups'), t('activity_popups_desc', [report.popupAttempts]));
  }

  if ((report.redirectChain || []).length > 1) {
    const chainHosts = report.redirectChain.map((u) => {
      try {
        return new URL(u).hostname;
      } catch {
        return u;
      }
    });
    addRow(
      'globe',
      t('activity_redirects'),
      t('activity_redirects_desc', [report.redirectChain.length]),
      chainHosts.join(' → ')
    );
  }

  if ((report.downloads || []).length > 0) {
    addRow('download', t('activity_downloads'), t('activity_downloads_desc', [report.downloads.length]));
  }

  const fp = report.fingerprinting || {};
  const fpActive = ['canvas', 'webgl', 'audio', 'fonts', 'webrtc'].filter((k) => fp[k] > 0);
  if (fpActive.length > 0) {
    addRow('fingerprint', t('activity_fingerprinting'), t('activity_fingerprinting_desc', [fpActive.join(', ')]));
  }

  if ((report.permissionsRequested || []).length > 0) {
    addRow('lock', t('activity_permissions'), t('activity_permissions_desc', [report.permissionsRequested.join(', ')]));
  }

  if (report.insecureForms > 0) {
    addRow('alert', t('activity_forms'), t('activity_forms_desc', [report.insecureForms]));
  }

  if (report.clipboardEvents > 0) {
    addRow('clipboard', t('activity_clipboard'), t('activity_clipboard_desc', [report.clipboardEvents]));
  }

  const st = report.storage || {};
  if (st.localStorageKeys || st.sessionStorageKeys || st.indexedDbDatabases || isExpert) {
    addRow(
      'info',
      t('activity_storage'),
      t('activity_storage_desc', [st.localStorageKeys || 0, st.sessionStorageKeys || 0, st.indexedDbDatabases || 0])
    );
  }

  if (list.children.length === 0) {
    list.appendChild(el('div', { className: 'muted', textContent: t('activity_none') }));
  }
}

function renderDeviceAccessSummary(report) {
  const ul = document.getElementById('deviceAccessList');
  if (!ul) return;
  ul.textContent = '';

  const totalCookies = (report.cookies || []).length;
  const st = report.storage || {};
  const storageItems = (st.localStorageKeys || 0) + (st.sessionStorageKeys || 0) + (st.indexedDbDatabases || 0);
  ul.appendChild(
    el('li', {
      textContent:
        totalCookies > 0 || storageItems > 0
          ? `• ${t('access_cookies_storage', [totalCookies, storageItems])}`
          : `• ${t('access_cookies_storage_none')}`,
    })
  );

  const companies = [...new Set((report.thirdPartyDomains || []).filter((d) => d.company).map((d) => d.company))];
  ul.appendChild(
    el('li', {
      textContent:
        companies.length > 0
          ? `• ${t('access_companies', [companies.length, companies.slice(0, 3).join(', ')])}`
          : `• ${t('access_companies_none')}`,
    })
  );

  const fp = report.fingerprinting || {};
  const traitLabels = [];
  const bn = currentSettings?.language === 'bn';
  if (fp.canvas > 0 || fp.webgl > 0) traitLabels.push(bn ? 'স্ক্রিন ও গ্রাফিক্স' : 'screen & graphics');
  if (fp.audio > 0) traitLabels.push(bn ? 'অডিও' : 'audio');
  if (fp.fonts > 0) traitLabels.push(bn ? 'ইনস্টল করা ফন্ট' : 'installed fonts');
  if (fp.webrtc > 0) traitLabels.push(bn ? 'নেটওয়ার্ক আইপি' : 'network IP');
  if (traitLabels.length > 0) {
    ul.appendChild(el('li', { textContent: `• ${t('access_device_traits', [traitLabels.join(', ')])}` }));
  }

  if ((report.permissionsRequested || []).length > 0) {
    ul.appendChild(el('li', { textContent: `• ${t('access_permissions', [report.permissionsRequested.join(', ')])}` }));
  }

  if (report.clipboardEvents > 0) {
    ul.appendChild(el('li', { textContent: `• ${t('access_clipboard')}` }));
  }

  ul.appendChild(el('li', { className: 'access-safe', textContent: `✓ ${t('access_protected_note')}` }));
}

function renderCookies(report, isExpert) {
  const filtered = categoryFilter
    ? report.cookies.filter((c) => c.category === categoryFilter)
    : report.cookies;

  document.getElementById('cookieSectionTitle').textContent = t('cookies_section_title', [report.cookies.length]);

  const filterChip = document.getElementById('activeFilterChip');
  if (categoryFilter) {
    filterChip.textContent = `${t(`cookies_${categoryFilter}`)} ✕`;
    setVisible('activeFilterChip', true);
  } else {
    setVisible('activeFilterChip', false);
  }

  // Plain-language purpose grouping so everyday users immediately grasp what cookies do
  const groupsWrap = document.getElementById('cookiePurposeGroups');
  groupsWrap.textContent = '';
  const purposeDefs = [
    { key: 'essential', cls: 'chip-green' },
    { key: 'preference', cls: 'chip-yellow' },
    { key: 'analytics', cls: 'chip-yellow' },
    { key: 'advertising', cls: 'chip-red' },
    { key: 'unknown', cls: '' },
  ];
  for (const def of purposeDefs) {
    const count = filtered.filter((c) => (c.purpose || 'unknown') === def.key).length;
    if (count === 0) continue;
    groupsWrap.appendChild(
      el('div', { className: 'purpose-row' }, [
        el('div', { className: 'purpose-head' }, [
          el('strong', { textContent: t(`purpose_${def.key}_title`) }),
          el('span', { className: `chip ${def.cls}`, textContent: String(count) }),
        ]),
        el('p', { className: 'purpose-desc', textContent: t(`purpose_${def.key}_desc`) }),
      ])
    );
  }

  const toggleRawBtn = document.getElementById('toggleRawCookiesBtn');
  const shouldHideRaw = !isExpert && !categoryFilter && !showRawCookiesInSimple && filtered.length > 0;
  setVisible('toggleRawCookiesBtn', !isExpert && !categoryFilter && filtered.length > 0);
  if (!isExpert && !categoryFilter && filtered.length > 0) {
    toggleRawBtn.textContent = showRawCookiesInSimple
      ? t('cookies_hide_raw')
      : t('cookies_show_raw', [filtered.length]);
  }

  const list = document.getElementById('cookieList');
  list.textContent = '';
  setVisible('cookieEmptyMsg', filtered.length === 0);
  setVisible('cookieList', !shouldHideRaw && filtered.length > 0);
  if (shouldHideRaw) return;

  for (const c of filtered) {
    const key = getCookieKey(c);
    const dotChar = c.category === 'green' ? '✓' : c.category === 'yellow' ? '!' : '✕';
    const dot = el('span', { className: `tile-dot dot-${c.category}`, textContent: dotChar, 'aria-hidden': 'true' });

    const cb = el('input', { type: 'checkbox', 'aria-label': `Select ${c.name}` });
    cb.checked = selectedCookies.has(key);
    cb.addEventListener('change', () => {
      if (cb.checked) selectedCookies.add(key);
      else selectedCookies.delete(key);
      updateBulkButtons(report, isExpert);
    });

    const delBtn = el('button', {
      className: 'btn-icon',
      type: 'button',
      'aria-label': `Delete ${c.name}`,
      onClick: () => askConfirmDelete('single', [key], 1),
    });
    delBtn.appendChild(createIcon('trash', 15));

    const headerRow = el('div', { className: 'cookie-row' }, [
      cb,
      dot,
      el('span', { className: 'cookie-name', textContent: isExpert ? c.name : `${t(`purpose_${c.purpose || 'unknown'}_title`)} (${c.name})` }),
      c.company ? el('span', { className: 'cookie-company', textContent: c.company }) : null,
      delBtn,
    ]);

    const firstReason = c.reasons?.[0];
    const whyText = firstReason ? t(firstReason.key, firstReason.params || []) : '';

    const item = el('li', { className: 'cookie-item' }, [
      headerRow,
      el('p', { className: 'cookie-why', textContent: whyText }),
    ]);

    if (isExpert) {
      const attrText = `${c.domain} • ${formatCookieLifetime(c.session, c.expirationDate)} • SameSite=${c.sameSite} • ${c.secure ? 'Secure' : 'No-Secure'} • ${c.httpOnly ? 'HttpOnly' : 'JS-Readable'}`;
      item.appendChild(el('div', { className: 'cookie-attrs', textContent: attrText }));
    }

    const nextCat = c.category === 'red' ? 'green' : c.category === 'green' ? 'yellow' : 'red';
    const overrideBtn = el('button', {
      className: 'report-wrong-btn',
      type: 'button',
      textContent: `${t('btn_report_wrong')} → ${t(`cookies_${nextCat}`)}`,
      onClick: async () => {
        const res = await sendMessage({
          type: 'PG_OVERRIDE_COOKIE',
          tabId: currentTabId,
          cookieName: c.name,
          category: nextCat,
        });
        if (res.report) {
          currentReport = res.report;
          renderAll();
          showToast(t('override_saved'), false, false);
        }
      },
    });

    item.appendChild(
      el('div', { className: 'cookie-actions' }, [
        el('span', { className: 'muted', style: 'font-size:0.75rem', textContent: formatCookieLifetime(c.session, c.expirationDate) }),
        overrideBtn,
      ])
    );

    list.appendChild(item);
  }
}

function updateBulkButtons(report, isExpert) {
  const redBtn = document.getElementById('deleteRedBtn');
  redBtn.textContent = t('btn_delete_red', [report.counts.red]);
  redBtn.disabled = report.counts.red === 0;

  const nonEssentialCount = report.cookies.filter((c) => c.purpose !== 'essential').length;
  const nonEssBtn = document.getElementById('deleteNonEssentialBtn');
  nonEssBtn.textContent = t('btn_delete_non_essential', [nonEssentialCount]);
  nonEssBtn.disabled = nonEssentialCount === 0;

  const selBtn = document.getElementById('deleteSelectedBtn');
  selBtn.textContent = t('btn_delete_selected', [selectedCookies.size]);
  setVisible('deleteSelectedBtn', selectedCookies.size > 0);
  setVisible('expertBulkActions', isExpert || selectedCookies.size > 0);
}

function askConfirmDelete(mode, keys, count) {
  if (count <= 0) return;
  pendingDeleteAction = { mode, keys };
  document.getElementById('confirmBody').textContent = t('confirm_delete_body', [count]);
  document.getElementById('confirmOkBtn').textContent = t('btn_confirm_delete', [count]);
  setVisible('confirmBox', true);
}

function showToast(text, showUndo, showReload) {
  document.getElementById('toastText').textContent = text;
  setVisible('undoBtn', showUndo);
  setVisible('reloadTabBtn', showReload);
  setVisible('toastBanner', true);
  if (undoTimer) clearTimeout(undoTimer);
  if (showUndo) {
    undoTimer = setTimeout(() => {
      setVisible('undoBtn', false);
    }, 10000);
  }
}

function renderAll() {
  if (!currentReport || !currentSettings) return;
  const isExpert = currentSettings.mode === 'expert';

  document.getElementById('siteHostname').textContent = currentReport.site || '—';
  const wlBadge = document.getElementById('whitelistBadge');
  wlBadge.textContent = `✓ ${t('status_whitelisted')}`;
  setVisible('whitelistBadge', currentReport.isWhitelisted);

  document.getElementById('countGreen').textContent = String(currentReport.counts.green);
  document.getElementById('countYellow').textContent = String(currentReport.counts.yellow);
  document.getElementById('countRed').textContent = String(currentReport.counts.red);

  const trustBtn = document.getElementById('trustSiteBtn');
  trustBtn.textContent = currentReport.isWhitelisted ? t('btn_untrust_site') : t('btn_trust_site');

  updateLangButtons(currentSettings.language);
  updateModeButtons(currentSettings.mode);
  renderScoreCard(currentReport, currentSettings);
  renderDeviceAccessSummary(currentReport);
  renderActivityList(currentReport, isExpert);
  renderCookies(currentReport, isExpert);
  updateBulkButtons(currentReport, isExpert);
}

async function loadActiveTabReport() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || typeof tab.id !== 'number') {
      throw new Error('No active tab');
    }
    currentTabId = tab.id;
    const settingsRes = await sendMessage({ type: 'PG_GET_SETTINGS' });
    currentSettings = settingsRes.settings || { language: 'en', mode: 'simple', theme: 'system' };
    await loadLocale(currentSettings.language);
    applyTheme(currentSettings.theme);
    translateDocument();

    const url = tab.url || '';
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      document.getElementById('siteHostname').textContent = url.split('/')[0] || 'browser';
      setVisible('loadingState', false);
      setVisible('restrictedState', true);
      return;
    }

    const res = await sendMessage({ type: 'PG_GET_TAB_REPORT', tabId: currentTabId });
    setVisible('loadingState', false);
    if (!res.ok || !res.report) {
      document.getElementById('restrictedTitle').textContent = t('status_error');
      document.getElementById('restrictedDesc').textContent = '';
      setVisible('restrictedState', true);
      return;
    }

    currentReport = res.report;
    currentSettings = res.settings || currentSettings;
    currentAiAnalysis = null;
    renderAiAnalysis(null);
    setVisible('aiErrorBox', false);
    setVisible('reportContent', true);
    renderAll();
  } catch (err) {
    setVisible('loadingState', false);
    document.getElementById('restrictedTitle').textContent = t('status_error');
    document.getElementById('restrictedDesc').textContent = err?.message || '';
    setVisible('restrictedState', true);
  }
}

function wireEvents() {
  document.getElementById('settingsBtn').appendChild(createIcon('settings', 18));
  document.getElementById('restrictedIcon').appendChild(createIcon('shield', 32));

  document.getElementById('settingsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  document.getElementById('openDashboardBtn').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('src/ui/dashboard/dashboard.html') });
  });

  document.getElementById('helpBtn').addEventListener('click', () => {
    const drawer = document.getElementById('helpDrawer');
    drawer.classList.toggle('hidden');
  });
  document.getElementById('closeHelpBtn').addEventListener('click', () => {
    setVisible('helpDrawer', false);
  });

  const switchLang = async (lang) => {
    const res = await sendMessage({ type: 'PG_UPDATE_SETTINGS', patch: { language: lang } });
    currentSettings = res.settings;
    await loadLocale(lang);
    translateDocument();
    renderAll();
    if (currentAiAnalysis) await runPopupAiAnalysis();
  };
  document.getElementById('langBnBtn').addEventListener('click', () => switchLang('bn'));
  document.getElementById('langEnBtn').addEventListener('click', () => switchLang('en'));

  const switchMode = async (mode) => {
    const res = await sendMessage({ type: 'PG_UPDATE_SETTINGS', patch: { mode } });
    currentSettings = res.settings;
    renderAll();
    if (currentAiAnalysis) await runPopupAiAnalysis();
  };
  document.getElementById('modeSimpleBtn').addEventListener('click', () => switchMode('simple'));
  document.getElementById('modeExpertBtn').addEventListener('click', () => switchMode('expert'));

  // Tile filtering
  for (const [id, cat] of [
    ['tileGreen', 'green'],
    ['tileYellow', 'yellow'],
    ['tileRed', 'red'],
  ]) {
    document.getElementById(id).addEventListener('click', () => {
      categoryFilter = categoryFilter === cat ? null : cat;
      for (const [tid, tcat] of [
        ['tileGreen', 'green'],
        ['tileYellow', 'yellow'],
        ['tileRed', 'red'],
      ]) {
        document.getElementById(tid).setAttribute('aria-pressed', String(categoryFilter === tcat));
      }
      document.getElementById('cookieAccordion').open = true;
      renderAll();
    });
  }
  document.getElementById('activeFilterChip').addEventListener('click', () => {
    categoryFilter = null;
    renderAll();
  });

  document.getElementById('toggleRawCookiesBtn').addEventListener('click', () => {
    showRawCookiesInSimple = !showRawCookiesInSimple;
    renderAll();
  });

  // Delete buttons
  document.getElementById('deleteRedBtn').addEventListener('click', () => {
    if (!currentReport) return;
    askConfirmDelete('red', [], currentReport.counts.red);
  });
  document.getElementById('deleteNonEssentialBtn').addEventListener('click', () => {
    if (!currentReport) return;
    const n = currentReport.cookies.filter((c) => c.purpose !== 'essential').length;
    askConfirmDelete('non_essential', [], n);
  });
  document.getElementById('deleteSelectedBtn').addEventListener('click', () => {
    askConfirmDelete('selected', [...selectedCookies], selectedCookies.size);
  });

  document.getElementById('confirmCancelBtn').addEventListener('click', () => {
    pendingDeleteAction = null;
    setVisible('confirmBox', false);
  });

  document.getElementById('confirmOkBtn').addEventListener('click', async () => {
    if (!pendingDeleteAction) return;
    const action = pendingDeleteAction;
    pendingDeleteAction = null;
    setVisible('confirmBox', false);

    const res = await sendMessage({
      type: 'PG_DELETE_COOKIES',
      tabId: currentTabId,
      mode: action.mode,
      selectedKeys: action.keys,
    });
    selectedCookies.clear();
    if (res.report) currentReport = res.report;
    renderAll();
    if (res.deletedCount > 0) {
      showToast(`${t('undo_banner', [res.deletedCount])} ${t('reload_prompt')}`, true, true);
    }
  });

  document.getElementById('undoBtn').addEventListener('click', async () => {
    const res = await sendMessage({ type: 'PG_UNDO_DELETE', tabId: currentTabId });
    if (res.report) currentReport = res.report;
    setVisible('toastBanner', false);
    renderAll();
  });

  document.getElementById('reloadTabBtn').addEventListener('click', async () => {
    await sendMessage({ type: 'PG_RELOAD_TAB', tabId: currentTabId });
    setTimeout(loadActiveTabReport, 600);
  });

  document.getElementById('trustSiteBtn').addEventListener('click', async () => {
    if (!currentReport?.site) return;
    const res = await sendMessage({
      type: 'PG_TOGGLE_WHITELIST',
      hostname: currentReport.site,
      tabId: currentTabId,
    });
    if (res.settings) currentSettings = res.settings;
    if (res.report) currentReport = res.report;
    renderAll();
  });

  document.getElementById('unblockSiteBtn').addEventListener('click', async () => {
    if (!currentReport?.site) return;
    const res = await sendMessage({
      type: 'PG_UNBLOCK_SITE',
      hostname: currentReport.site,
      tabId: currentTabId,
    });
    if (res.settings) currentSettings = res.settings;
    if (res.report) currentReport = res.report;
    renderAll();
  });

  document.getElementById('aiAnalyzeBtn').addEventListener('click', runPopupAiAnalysis);
  document.getElementById('aiRetryBtn').addEventListener('click', runPopupAiAnalysis);
  document.getElementById('aiReloadExtBtn').addEventListener('click', () => {
    try {
      chrome.runtime.reload();
    } catch {
      chrome.tabs.create({ url: 'chrome://extensions' });
    }
  });
}

function renderAiAnalysis(analysis, keepErrorBox = false) {
  const pill = document.getElementById('aiStatusPill');
  const wrap = document.getElementById('aiResultWrap');
  if (!analysis) {
    setVisible('aiStatusPill', false);
    setVisible('aiHintText', true);
    setVisible('aiResultWrap', false);
    wrap.textContent = '';
    return;
  }

  pill.textContent = analysis.status === 'ai' ? t('ai_status_ai') : t('ai_status_fallback');
  pill.className = `chip ${analysis.status === 'ai' ? 'chip-green' : 'chip-yellow'}`;
  setVisible('aiStatusPill', true);
  setVisible('aiHintText', false);
  if (!keepErrorBox) {
    setVisible('aiErrorBox', false);
  }
  setVisible('aiResultWrap', true);

  renderStructuredAiReport(wrap, analysis, {
    t,
    isExpert: currentSettings?.mode === 'expert',
  });
}

function isStaleWorkerError(errText) {
  return /Unknown message type|Receiving end does not exist|Could not establish connection|Extension context invalidated/i.test(
    String(errText || '')
  );
}

async function runPopupAiAnalysis() {
  if (isAnalyzingAi) return;
  const errBox = document.getElementById('aiErrorBox');
  const errEl = document.getElementById('aiErrorText');
  const reloadBtn = document.getElementById('aiReloadExtBtn');
  const hintEl = document.getElementById('aiHintText');
  const btn = document.getElementById('aiAnalyzeBtn');
  document.getElementById('aiAccordion').open = true;

  if (!currentReport) {
    errEl.textContent = t('status_error');
    reloadBtn.classList.add('hidden');
    errBox.classList.remove('hidden');
    return;
  }

  isAnalyzingAi = true;
  btn.disabled = true;
  btn.textContent = t('ai_btn_analyzing');
  errBox.classList.add('hidden');
  reloadBtn.classList.add('hidden');
  hintEl.textContent = t('ai_btn_analyzing');
  setVisible('aiHintText', !currentAiAnalysis);

  try {
    let res = null;
    let workerError = '';
    try {
      res = await sendMessage({
        type: 'PG_AI_ANALYZE_SITE',
        tabId: currentTabId,
        report: currentReport,
      });
      if (!res?.ok || !res.analysis) {
        workerError = res?.error || 'Background worker returned no analysis.';
      }
    } catch (msgErr) {
      workerError = msgErr?.message || 'Background worker connection failed.';
    }

    if (res?.ok && res.analysis) {
      currentAiAnalysis = res.analysis;
      renderAiAnalysis(currentAiAnalysis);
      return;
    }

    console.error('[PrivacyGuard] AI analysis background call failed:', workerError);

    // If background worker is stale/disconnected, run direct local analysis on currentReport
    // and show a non-blocking reload notice so the user still sees full verified analysis.
    if (isStaleWorkerError(workerError)) {
      const localAnalysis = await analyzeWebsiteRisk(currentReport, {
        settingsOverride: currentSettings,
      });
      currentAiAnalysis = localAnalysis;
      errEl.textContent = t('ai_stale_sw_notice', [workerError]);
      reloadBtn.classList.remove('hidden');
      errBox.classList.remove('hidden');
      renderAiAnalysis(currentAiAnalysis, true);
      return;
    }

    errEl.textContent = workerError || t('ai_err_unavailable');
    errBox.classList.remove('hidden');
    hintEl.textContent = t('ai_not_analyzed');
  } catch (err) {
    console.error('[PrivacyGuard] AI analysis render/runtime error:', err);
    errEl.textContent = err?.message || t('ai_err_unavailable');
    errBox.classList.remove('hidden');
    hintEl.textContent = t('ai_not_analyzed');
  } finally {
    isAnalyzingAi = false;
    btn.disabled = false;
    btn.textContent = t('ai_btn_analyze');
  }
}

wireEvents();
loadActiveTabReport();
