import { applyTheme, loadLocale, t, translateDocument } from '../shared/i18n.js';
import { renderStructuredAiReport } from '../shared/ai-report-view.js';
import { analyzeWebsiteRisk } from '../../background/ai-analysis.js';
import { el, formatDateTime, sendMessage, triggerLocalDownload } from '../shared/utils.js';

let dashData = null;
let activeView = 'overview';

function switchView(view) {
  activeView = view;
  document.querySelectorAll('.nav-btn[data-view]').forEach((b) => {
    b.classList.toggle('active', b.getAttribute('data-view') === view);
  });
  document.querySelectorAll('.view-panel').forEach((p) => {
    p.classList.toggle('hidden', p.id !== `view-${view}`);
  });
  if (view === 'permissions') {
    loadPermissionsAudit();
  }
}

function renderWeeklyChart(stats) {
  const wrap = document.getElementById('weeklyChartWrap');
  wrap.textContent = '';

  const days = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000);
    const key = d.toISOString().slice(0, 10);
    days.push({
      label: key.slice(5),
      seen: stats.dailyTrackers?.[key] || 0,
      blocked: stats.dailyBlocked?.[key] || 0,
    });
  }

  const maxVal = Math.max(5, ...days.map((d) => Math.max(d.seen, d.blocked)));
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', '0 0 420 170');
  svg.setAttribute('width', '100%');
  svg.setAttribute('height', '170');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', t('dash_weekly_chart'));

  days.forEach((d, idx) => {
    const xBase = 20 + idx * 56;
    const hSeen = Math.round((d.seen / maxVal) * 110);
    const hBlocked = Math.round((d.blocked / maxVal) * 110);

    const r1 = document.createElementNS(svgNS, 'rect');
    r1.setAttribute('x', String(xBase));
    r1.setAttribute('y', String(135 - hSeen));
    r1.setAttribute('width', '18');
    r1.setAttribute('height', String(hSeen));
    r1.setAttribute('rx', '4');
    r1.setAttribute('fill', '#2563EB');
    svg.appendChild(r1);

    const r2 = document.createElementNS(svgNS, 'rect');
    r2.setAttribute('x', String(xBase + 22));
    r2.setAttribute('y', String(135 - hBlocked));
    r2.setAttribute('width', '18');
    r2.setAttribute('height', String(hBlocked));
    r2.setAttribute('rx', '4');
    r2.setAttribute('fill', '#16A34A');
    svg.appendChild(r2);

    const lbl = document.createElementNS(svgNS, 'text');
    lbl.setAttribute('x', String(xBase + 20));
    lbl.setAttribute('y', '154');
    lbl.setAttribute('text-anchor', 'middle');
    lbl.setAttribute('font-size', '10');
    lbl.setAttribute('fill', 'currentColor');
    lbl.textContent = d.label;
    svg.appendChild(lbl);
  });

  wrap.appendChild(svg);
  wrap.appendChild(
    el('div', { className: 'muted', style: 'font-size:0.8rem; display:flex; gap:14px;' }, [
      el('span', { textContent: '■ Seen', style: 'color:#2563EB' }),
      el('span', { textContent: '■ Blocked', style: 'color:#16A34A' }),
    ])
  );
}

function renderBarList(containerId, items) {
  const wrap = document.getElementById(containerId);
  wrap.textContent = '';
  if (!items.length) {
    wrap.appendChild(el('span', { className: 'muted', textContent: 'No data recorded yet.' }));
    return;
  }
  const max = Math.max(1, ...items.map((i) => i.value));
  for (const item of items) {
    const pct = Math.round((item.value / max) * 100);
    wrap.appendChild(
      el('div', { className: 'bar-row' }, [
        el('div', { className: 'bar-meta' }, [
          el('span', { textContent: item.label }),
          el('strong', { textContent: String(item.value) }),
        ]),
        el('div', { className: 'bar-track' }, [
          el('div', { className: 'bar-fill', style: `width:${pct}%` }),
        ]),
      ])
    );
  }
}

function renderOverview() {
  const sites = Object.values(dashData.siteHistory || {});
  const stats = dashData.stats || {};
  const timeline = dashData.timeline || [];

  const total7dTrackers = Object.entries(stats.dailyTrackers || {})
    .filter(([k]) => Date.now() - new Date(k).getTime() <= 7 * 86400000)
    .reduce((acc, [, v]) => acc + v, 0);

  document.getElementById('statSites').textContent = String(sites.length);
  document.getElementById('statTrackers').textContent = String(total7dTrackers);
  document.getElementById('statRedRemoved').textContent = String(stats.redCookiesRemoved || 0);
  document.getElementById('statWarnings').textContent = String(stats.warningsTriggered || 0);

  renderWeeklyChart(stats);

  const companies = Object.entries(stats.topCompanies || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([label, value]) => ({ label, value }));
  renderBarList('topCompaniesList', companies);

  const topSites = sites
    .map((s) => ({
      label: s.site,
      value: (s.thirdPartyDomains || []).filter((d) => d.company).length,
    }))
    .filter((x) => x.value > 0)
    .sort((a, b) => b.value - a.value)
    .slice(0, 10);
  renderBarList('topSitesList', topSites);

  const warnUl = document.getElementById('recentWarningsList');
  warnUl.textContent = '';
  const recent = timeline
    .filter((e) => e.type === 'warning' || e.type === 'download' || e.type === 'redirect_flagged')
    .slice(0, 8);
  if (!recent.length) {
    warnUl.appendChild(el('li', { className: 'muted', textContent: 'No warnings or downloads yet.' }));
  } else {
    for (const r of recent) {
      warnUl.appendChild(
        el('li', {}, [
          el('strong', { textContent: `${r.site} ` }),
          el('span', { className: 'muted', textContent: `(${formatDateTime(r.timestamp)}) — ` }),
          el('span', { textContent: r.detail }),
        ])
      );
    }
  }
}

function renderSitesTable() {
  const q = document.getElementById('siteSearchInput').value.trim().toLowerCase();
  const sort = document.getElementById('siteSortSelect').value;
  let sites = Object.values(dashData.siteHistory || {});
  if (q) sites = sites.filter((s) => s.site.toLowerCase().includes(q));

  if (sort === 'scoreAsc') {
    sites.sort((a, b) => (a.score ?? 100) - (b.score ?? 100));
  } else if (sort === 'redDesc') {
    sites.sort((a, b) => (b.counts?.red || 0) - (a.counts?.red || 0));
  } else {
    sites.sort((a, b) => (b.lastVisit || 0) - (a.lastVisit || 0));
  }

  const tbody = document.getElementById('sitesTableBody');
  tbody.textContent = '';
  const wl = new Set(dashData.settings?.whitelist || []);

  for (const s of sites) {
    const trusted = wl.has(s.site);
    const verdictClass = s.verdict === 'safe' ? 'chip-green' : s.verdict === 'caution' ? 'chip-yellow' : 'chip-red';
    const trackerCount = (s.thirdPartyDomains || []).filter((d) => d.company).length;

    const actions = el('div', { style: 'display:flex; gap:6px; flex-wrap:wrap;' }, [
      el('button', {
        className: 'btn btn-sm',
        type: 'button',
        textContent: trusted ? 'Untrust' : 'Trust',
        onClick: async () => {
          const res = await sendMessage({ type: 'PG_TOGGLE_WHITELIST', hostname: s.site });
          if (res.settings) dashData.settings = res.settings;
          renderSitesTable();
        },
      }),
      el('button', {
        className: 'btn btn-sm',
        type: 'button',
        textContent: 'Details',
        onClick: () => showSiteDetail(s),
      }),
      el('button', {
        className: 'btn btn-sm',
        type: 'button',
        textContent: 'Clear',
        onClick: async () => {
          await sendMessage({ type: 'PG_DELETE_SITE_HISTORY', site: s.site });
          delete dashData.siteHistory[s.site];
          renderSitesTable();
          renderOverview();
        },
      }),
    ]);

    tbody.appendChild(
      el('tr', {}, [
        el('td', { textContent: s.site }),
        el('td', {}, [el('span', { className: `chip ${verdictClass}`, textContent: `${s.score} (${t(`verdict_${s.verdict}`)})` })]),
        el('td', { textContent: String(s.counts?.red || 0) }),
        el('td', { textContent: String(trackerCount) }),
        el('td', { textContent: formatDateTime(s.lastVisit) }),
        el('td', {}, [actions]),
      ])
    );
  }
}

function showSiteDetail(site) {
  const card = document.getElementById('siteDetailCard');
  card.textContent = '';
  card.classList.remove('hidden');

  card.appendChild(el('h2', { textContent: `Details: ${site.site}` }));
  card.appendChild(
    el('p', {
      className: 'muted',
      textContent: `Score ${site.score}/100 • Cookies: ${site.counts?.green || 0} green, ${site.counts?.yellow || 0} yellow, ${site.counts?.red || 0} red • Hidden iframes: ${site.hiddenIframes || 0} • Popups: ${site.popupAttempts || 0}`,
    })
  );

  if ((site.thirdPartyDomains || []).length) {
    card.appendChild(el('h3', { textContent: 'Third-party domains' }));
    const ul = el('ul', { className: 'simple-list' });
    site.thirdPartyDomains.slice(0, 20).forEach((d) => {
      ul.appendChild(el('li', { textContent: `${d.domain} — ${d.company || 'Unknown'} (×${d.requestCount})` }));
    });
    card.appendChild(ul);
  }

  if ((site.history || []).length) {
    card.appendChild(el('h3', { textContent: 'Score history' }));
    const ul = el('ul', { className: 'simple-list' });
    site.history.forEach((h) => {
      ul.appendChild(el('li', { textContent: `${formatDateTime(h.scannedAt)}: ${h.score}/100 (${h.verdict}), ${h.trackerCount} tracker(s)` }));
    });
    card.appendChild(ul);
  }

  // AI Security Analysis integration inside existing Site Details card
  const aiWrap = el('div', { className: 'ai-detail-box' });
  const aiOutput = el('div', { style: 'margin-top:10px;' });
  let isSiteAnalyzing = false;
  const runSiteAi = async () => {
    if (isSiteAnalyzing) return;
    isSiteAnalyzing = true;
    analyzeBtn.disabled = true;
    analyzeBtn.textContent = t('ai_btn_analyzing');
    aiOutput.textContent = '';
    try {
      let res = null;
      let workerError = '';
      try {
        res = await sendMessage({ type: 'PG_AI_ANALYZE_SITE', report: site });
        if (!res?.ok || !res.analysis) {
          workerError = res?.error || 'Background worker returned no analysis.';
        }
      } catch (msgErr) {
        workerError = msgErr?.message || 'Background worker connection failed.';
      }

      let a = res?.ok ? res.analysis : null;
      if (!a && /Unknown message type|Receiving end does not exist|Could not establish connection/i.test(workerError)) {
        console.error('[PrivacyGuard] Dashboard AI background call failed:', workerError);
        a = await analyzeWebsiteRisk(site, { settingsOverride: dashData?.settings });
        aiOutput.appendChild(el('p', { className: 'ai-err', textContent: t('ai_stale_sw_notice', [workerError]) }));
        aiOutput.appendChild(
          el('button', {
            className: 'btn btn-sm btn-primary',
            type: 'button',
            style: 'margin:6px 0;',
            textContent: t('ai_btn_reload_ext'),
            onClick: () => chrome.runtime.reload(),
          })
        );
      }

      if (!a) {
        aiOutput.appendChild(el('p', { className: 'ai-err', textContent: workerError || t('ai_err_unavailable') }));
        aiOutput.appendChild(
          el('button', {
            className: 'btn btn-sm',
            type: 'button',
            style: 'margin-top:6px;',
            textContent: t('ai_btn_retry'),
            onClick: runSiteAi,
          })
        );
        return;
      }

      const badgeCls = a.status === 'ai' ? 'chip-green' : 'chip-yellow';
      aiOutput.appendChild(
        el('div', { style: 'display:flex; gap:8px; align-items:center; margin-bottom:8px; flex-wrap:wrap;' }, [
          el('span', { className: `chip ${badgeCls}`, textContent: a.status === 'ai' ? t('ai_status_ai') : t('ai_status_fallback') }),
        ])
      );
      const reportBox = el('div');
      renderStructuredAiReport(reportBox, a, {
        t,
        isExpert: dashData?.settings?.mode === 'expert',
      });
      aiOutput.appendChild(reportBox);
    } catch (err) {
      console.error('[PrivacyGuard] Dashboard AI analysis error:', err);
      aiOutput.appendChild(el('p', { className: 'ai-err', textContent: err?.message || t('ai_err_unavailable') }));
      aiOutput.appendChild(
        el('button', {
          className: 'btn btn-sm',
          type: 'button',
          style: 'margin-top:6px;',
          textContent: t('ai_btn_retry'),
          onClick: runSiteAi,
        })
      );
    } finally {
      isSiteAnalyzing = false;
      analyzeBtn.disabled = false;
      analyzeBtn.textContent = `${t('ai_section_title')}: ${t('ai_btn_analyze')}`;
    }
  };
  const analyzeBtn = el('button', {
    className: 'btn btn-primary btn-sm',
    type: 'button',
    textContent: `${t('ai_section_title')}: ${t('ai_btn_analyze')}`,
    onClick: runSiteAi,
  });
  aiWrap.appendChild(analyzeBtn);
  aiWrap.appendChild(aiOutput);
  card.appendChild(aiWrap);
}

function renderTimeline() {
  const siteQ = document.getElementById('tlSiteFilter').value.trim().toLowerCase();
  const typeQ = document.getElementById('tlTypeFilter').value;
  const dateQ = document.getElementById('tlDateFilter').value;

  let entries = dashData.timeline || [];
  if (siteQ) entries = entries.filter((e) => (e.site || '').toLowerCase().includes(siteQ));
  if (typeQ) entries = entries.filter((e) => e.type === typeQ);
  if (dateQ) {
    entries = entries.filter((e) => new Date(e.timestamp).toISOString().slice(0, 10) === dateQ);
  }

  const tbody = document.getElementById('timelineTableBody');
  tbody.textContent = '';
  for (const e of entries.slice(0, 300)) {
    tbody.appendChild(
      el('tr', {}, [
        el('td', { textContent: formatDateTime(e.timestamp) }),
        el('td', { textContent: e.site || '—' }),
        el('td', {}, [el('span', { className: 'chip', textContent: e.type })]),
        el('td', { textContent: e.detail }),
      ])
    );
  }
}

function renderDownloads() {
  const tbody = document.getElementById('downloadsTableBody');
  tbody.textContent = '';
  for (const d of dashData.downloads || []) {
    const statusCls = d.status === 'cancelled' || d.status === 'paused' ? 'chip-red' : d.status === 'kept' ? 'chip-yellow' : 'chip-green';
    tbody.appendChild(
      el('tr', {}, [
        el('td', { textContent: formatDateTime(d.timestamp) }),
        el('td', { textContent: d.filename }),
        el('td', { textContent: d.sourceSite || '—' }),
        el('td', {}, [el('span', { className: `chip ${statusCls}`, textContent: d.status })]),
        el('td', { textContent: (d.reasons || []).join('; ') || 'No risks flagged' }),
      ])
    );
  }
}

async function loadPermissionsAudit(extraOrigins = []) {
  const res = await sendMessage({ type: 'PG_AUDIT_PERMISSIONS', extraOrigins });
  const tbody = document.getElementById('permissionsTableBody');
  tbody.textContent = '';
  for (const row of res.results || []) {
    const p = row.permissions || {};
    tbody.appendChild(
      el('tr', {}, [
        el('td', { textContent: row.origin }),
        el('td', { textContent: p.camera || 'default' }),
        el('td', { textContent: p.microphone || 'default' }),
        el('td', { textContent: p.location || 'default' }),
        el('td', { textContent: p.notifications || 'default' }),
        el('td', { textContent: p.popups || 'default' }),
        el('td', { textContent: p.automaticDownloads || 'default' }),
        el('td', {}, [
          el('button', {
            className: 'btn btn-sm',
            type: 'button',
            textContent: t('perm_reset'),
            onClick: async () => {
              await sendMessage({ type: 'PG_RESET_PERMISSIONS', origin: row.origin });
              loadPermissionsAudit(extraOrigins);
            },
          }),
        ]),
      ])
    );
  }
}

async function loadDataAndRender() {
  dashData = await sendMessage({ type: 'PG_GET_DASHBOARD_DATA' });
  const settings = dashData.settings || {};
  await loadLocale(settings.language || 'en');
  applyTheme(settings.theme || 'system');
  translateDocument();

  document.getElementById('dashLangBn').setAttribute('aria-pressed', String(settings.language === 'bn'));
  document.getElementById('dashLangEn').setAttribute('aria-pressed', String(settings.language !== 'bn'));

  renderOverview();
  renderSitesTable();
  renderTimeline();
  renderDownloads();
}

function wireEvents() {
  document.querySelectorAll('.nav-btn[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
  });
  document.getElementById('sideSettingsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  const switchLang = async (lang) => {
    await sendMessage({ type: 'PG_UPDATE_SETTINGS', patch: { language: lang } });
    await loadDataAndRender();
  };
  document.getElementById('dashLangBn').addEventListener('click', () => switchLang('bn'));
  document.getElementById('dashLangEn').addEventListener('click', () => switchLang('en'));

  document.getElementById('siteSearchInput').addEventListener('input', renderSitesTable);
  document.getElementById('siteSortSelect').addEventListener('change', renderSitesTable);
  document.getElementById('tlSiteFilter').addEventListener('input', renderTimeline);
  document.getElementById('tlTypeFilter').addEventListener('change', renderTimeline);
  document.getElementById('tlDateFilter').addEventListener('change', renderTimeline);

  document.getElementById('permCheckBtn').addEventListener('click', () => {
    const val = document.getElementById('permOriginInput').value.trim();
    loadPermissionsAudit(val ? [val] : []);
  });
  document.getElementById('permResetAllBtn').addEventListener('click', async () => {
    await sendMessage({ type: 'PG_RESET_ALL_PERMISSIONS' });
    loadPermissionsAudit();
  });

  document.getElementById('exportJsonBtn').addEventListener('click', () => {
    triggerLocalDownload('privacyguard-report.json', JSON.stringify(dashData, null, 2), 'application/json');
  });
  document.getElementById('exportCsvBtn').addEventListener('click', () => {
    const rows = [['timestamp', 'site', 'type', 'detail']];
    for (const item of dashData.timeline || []) {
      rows.push([
        new Date(item.timestamp).toISOString(),
        item.site,
        item.type,
        `"${String(item.detail || '').replace(/"/g, '""')}"`,
      ]);
    }
    triggerLocalDownload('privacyguard-timeline.csv', rows.map((r) => r.join(',')).join('\n'), 'text/csv');
  });
  document.getElementById('printBtn').addEventListener('click', () => window.print());
}

wireEvents();
loadDataAndRender();
