/**
 * @fileoverview Shared safe DOM renderer for the 12-section PrivacyGuard AI Security Analysis report.
 * Used by both the Popup accordion and Dashboard Site Details view.
 */

import { el } from './utils.js';

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'informational']);

function safeSev(val, fallback = 'informational') {
  const s = String(val || '').toLowerCase();
  return VALID_SEVERITIES.has(s) ? s : fallback;
}

function severityClass(sev) {
  switch (sev) {
    case 'critical':
    case 'high':
      return 'chip-red';
    case 'medium':
      return 'chip-yellow';
    case 'low':
      return 'chip-green';
    default:
      return '';
  }
}

/**
 * Render the complete 12-section structured AI Security Analysis report into container.
 * @param {HTMLElement} container
 * @param {Object} analysis
 * @param {{t: Function, isExpert: boolean}} opts
 */
export function renderStructuredAiReport(container, analysis, { t, isExpert }) {
  container.textContent = '';
  if (!analysis) return;

  const se = analysis.scoreExplanation || {};
  const sec = analysis.sections || {};
  const assess = analysis.assessments || {};

  // 1-3. Website Info + Score + Verdict
  const infoBlock = el('div', { className: 'ai-block' }, [
    el('div', { style: 'display:flex; justify-content:space-between; align-items:center; gap:6px; flex-wrap:wrap;' }, [
      el('strong', { textContent: `${analysis.website} (${analysis.score}/100 — ${t(`verdict_${analysis.classification || 'safe'}`)})` }),
      el('span', {
        className: `ai-sev ${severityClass(safeSev(analysis.highestSeverity, 'low'))}`,
        textContent: t(`ai_sev_${safeSev(analysis.highestSeverity, 'low')}`),
      }),
    ]),
    el('p', { className: 'ai-copy muted', textContent: se.scoreMeaning || '' }),
  ]);
  if (isExpert && analysis.url) {
    infoBlock.appendChild(el('div', { className: 'muted', style: 'font-size:0.75rem; margin-top:2px;', textContent: analysis.url }));
  }
  container.appendChild(infoBlock);

  // 4. Why This Score Was Assigned (exact verified breakdown)
  const scoreBlock = el('div', { className: 'ai-block' }, [
    el('strong', { textContent: t('ai_lbl_why_score') }),
    el('p', { className: 'ai-copy', textContent: se.whyAssigned || '' }),
  ]);
  if ((se.contributions || []).length > 0) {
    const contribUl = el('ul', { className: 'ai-list' });
    for (const c of se.contributions) {
      const capText = isExpert && c.cap ? ` (cap -${c.cap})` : '';
      contribUl.appendChild(
        el('li', { textContent: `${c.label}: -${c.pointsDeducted} pts${capText}` })
      );
    }
    scoreBlock.appendChild(contribUl);
  }
  if (se.scoreSensitivity) {
    scoreBlock.appendChild(el('p', { className: 'ai-copy muted', textContent: se.scoreSensitivity }));
  }
  container.appendChild(scoreBlock);

  // 3b. Risk Category Assessments (6 domains)
  const assessBlock = el('div', { className: 'ai-block' }, [
    el('strong', { textContent: t('ai_lbl_assessments') }),
  ]);
  const assessGrid = el('div', { style: 'display:flex; flex-wrap:wrap; gap:4px; margin-top:5px;' });
  const labels = [
    ['overallPrivacyRisk', 'Privacy'],
    ['trackingAndDataCollection', 'Tracking'],
    ['connectionSecurity', 'Connection'],
    ['suspiciousBehaviour', 'Behaviour'],
    ['permissionExposure', 'Permissions'],
    ['phishingAndDownloadRisk', 'Phishing/DL'],
  ];
  for (const [key, shortLabel] of labels) {
    const sev = safeSev(assess[key], 'informational');
    assessGrid.appendChild(
      el('span', {
        className: `ai-sev ${severityClass(sev)}`,
        textContent: `${shortLabel}: ${t(`ai_sev_${sev}`)}`,
      })
    );
  }
  assessBlock.appendChild(assessGrid);
  container.appendChild(assessBlock);

  // 5. Detailed Security Findings
  const findingsBlock = el('div', { className: 'ai-block' }, [
    el('strong', { textContent: t('ai_lbl_findings') }),
  ]);
  const findingsUl = el('ul', { className: 'ai-list' });
  for (const f of analysis.findings || analysis.concerns || []) {
    const sev = safeSev(f.severity, 'medium');
    const li = el('li', {}, [
      el('span', { className: `ai-sev ${severityClass(sev)}`, textContent: t(`ai_sev_${sev}`) }),
      el('strong', { textContent: f.title }),
      f.evidence ? el('div', { className: 'muted', textContent: f.evidence }) : null,
      f.whyItMatters || f.explanation
        ? el('div', { style: 'margin-top:2px;', textContent: f.whyItMatters || f.explanation })
        : null,
    ]);
    if (isExpert && f.consequence) {
      li.appendChild(el('div', { className: 'muted', style: 'font-size:0.76rem;', textContent: f.consequence }));
    }
    if (f.recommendation) {
      li.appendChild(el('div', { className: 'muted', style: 'font-size:0.76rem;', textContent: `→ ${f.recommendation}` }));
    }
    findingsUl.appendChild(li);
  }
  findingsBlock.appendChild(findingsUl);
  container.appendChild(findingsBlock);

  // 6. Cookie & Tracker Analysis
  if (sec.cookieAndTracker) {
    container.appendChild(
      el('div', { className: 'ai-block' }, [
        el('strong', { textContent: t('ai_lbl_cookies_trackers') }),
        el('p', { className: 'ai-copy muted', textContent: sec.cookieAndTracker.summary }),
      ])
    );
  }

  // 7. Connection & Behaviour Analysis
  if (sec.connectionAndBehaviour) {
    const cbBlock = el('div', { className: 'ai-block' }, [
      el('strong', { textContent: t('ai_lbl_conn_behaviour') }),
      el('p', { className: 'ai-copy muted', textContent: sec.connectionAndBehaviour.summary }),
    ]);
    if (isExpert && sec.connectionAndBehaviour.storageSummary) {
      const st = sec.connectionAndBehaviour.storageSummary;
      cbBlock.appendChild(
        el('div', {
          className: 'muted',
          style: 'font-size:0.75rem; margin-top:2px;',
          textContent: `Storage: ${st.localStorageKeys} localStorage, ${st.sessionStorageKeys} sessionStorage, ${st.indexedDbDatabases} IndexedDB`,
        })
      );
    }
    container.appendChild(cbBlock);
  }

  // 8. Permission Analysis
  if (sec.permissions) {
    container.appendChild(
      el('div', { className: 'ai-block' }, [
        el('strong', { textContent: t('ai_lbl_permissions') }),
        el('p', { className: 'ai-copy muted', textContent: sec.permissions.summary }),
      ])
    );
  }

  // 9. Positive Security Indicators
  if ((sec.positives || []).length > 0) {
    const posUl = el('ul', { className: 'ai-list' });
    sec.positives.forEach((p) => posUl.appendChild(el('li', { textContent: `✓ ${p}` })));
    container.appendChild(
      el('div', { className: 'ai-block' }, [
        el('strong', { textContent: t('ai_lbl_positives') }),
        posUl,
      ])
    );
  }

  // 10. Major Privacy Concerns
  if ((sec.majorConcerns || []).length > 0) {
    const mcUl = el('ul', { className: 'ai-list' });
    sec.majorConcerns.forEach((m) => mcUl.appendChild(el('li', { textContent: m })));
    container.appendChild(
      el('div', { className: 'ai-block' }, [
        el('strong', { textContent: t('ai_lbl_concerns') }),
        mcUl,
      ])
    );
  }

  // 11. Recommended Actions
  const recUl = el('ul', { className: 'ai-list' });
  (analysis.recommendations || []).forEach((r) => recUl.appendChild(el('li', { textContent: r })));
  container.appendChild(
    el('div', { className: 'ai-block' }, [
      el('strong', { textContent: t('ai_lbl_actions') }),
      recUl,
    ])
  );

  // 12. Final Overall Assessment + Unavailable/Untested Signals + Meta
  const finalBlock = el('div', { className: 'ai-block' }, [
    el('strong', { textContent: t('ai_lbl_summary') }),
    el('p', { className: 'ai-copy', textContent: analysis.finalAssessment || analysis.summary || '' }),
  ]);
  if ((sec.unavailableSignals || []).length > 0) {
    const untUl = el('ul', { className: 'ai-list muted', style: 'font-size:0.76rem;' });
    sec.unavailableSignals.forEach((u) => untUl.appendChild(el('li', { textContent: u })));
    finalBlock.appendChild(el('div', { className: 'muted', style: 'font-size:0.76rem; margin-top:6px; font-weight:600;', textContent: t('ai_lbl_untested') }));
    finalBlock.appendChild(untUl);
  }
  const ts = analysis.analyzedAt ? new Date(analysis.analyzedAt).toLocaleTimeString() : '';
  const fallbackNote = analysis.fallbackReason ? ` (${analysis.fallbackReason})` : '';
  finalBlock.appendChild(
    el('div', {
      className: 'muted ai-meta',
      style: 'margin-top:6px;',
      textContent: `${analysis.sourceLabel || ''}${fallbackNote} • ${ts}`,
    })
  );
  container.appendChild(finalBlock);
}
