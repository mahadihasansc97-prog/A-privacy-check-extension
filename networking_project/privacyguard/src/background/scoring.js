/**
 * @fileoverview Privacy & security risk scoring engine for PrivacyGuard.
 * Computes a 0-100 score, verdict band, top 3 explanation reasons, and updates
 * the per-tab toolbar badge.
 */

export const SCORE_WEIGHTS = {
  RED_COOKIE_EACH: 3,
  RED_COOKIE_MAX: 24,
  YELLOW_COOKIE_EACH: 1,
  YELLOW_COOKIE_MAX: 8,
  KNOWN_TRACKER_EACH: 2,
  KNOWN_TRACKER_MAX: 20,
  FP_CANVAS: 6,
  FP_WEBGL: 4,
  FP_AUDIO: 4,
  FP_FONTS: 6,
  FP_WEBRTC: 6,
  HIDDEN_IFRAME_EACH: 4,
  HIDDEN_IFRAME_MAX: 12,
  POPUP_EACH: 4,
  POPUP_MAX: 12,
  LONG_REDIRECT_CHAIN: 8,
  INSECURE_HTTP: 15,
  BAD_DOMAIN_MAX_SCORE: 10,
  LOOKALIKE_DOMAIN: 30,
  CLIPBOARD_HIJACK: 10,
  RISKY_DOWNLOAD_NO_GESTURE: 20,
};

const VERDICT_COLORS = {
  safe: '#16A34A',
  caution: '#D97706',
  risky: '#DC2626',
  neutral: '#5B6B7C',
};

/**
 * Compute privacy/risk score (0-100), verdict band, and top 3 explanation reasons.
 * @param {Object} signals
 * @param {{green: number, yellow: number, red: number}} signals.counts
 * @param {Array<{domain: string, company: string|null}>} signals.thirdPartyDomains
 * @param {{canvas: number, webgl: number, audio: number, fonts: number, webrtc: number}} signals.fingerprinting
 * @param {number} signals.hiddenIframes
 * @param {number} signals.popupAttempts
 * @param {Array<string>} signals.redirectChain
 * @param {boolean} signals.isHttp
 * @param {number} signals.insecureForms
 * @param {boolean} signals.isBadDomain
 * @param {string|null} signals.lookalikeOf
 * @param {number} signals.clipboardEvents
 * @param {number} signals.riskyDownloadsNoGesture
 * @returns {{score: number, verdict: "safe"|"caution"|"risky", scoreReasons: Array<{key: string, params?: Array<string>, penalty: number}>}}
 */
export function calculateRiskScore(signals) {
  let score = 100;
  const reasons = [];

  const redCount = signals.counts?.red || 0;
  if (redCount > 0) {
    const p = Math.min(SCORE_WEIGHTS.RED_COOKIE_MAX, redCount * SCORE_WEIGHTS.RED_COOKIE_EACH);
    score -= p;
    reasons.push({ key: 'score_reason_red_cookies', params: [String(redCount)], penalty: p });
  }

  const yellowCount = signals.counts?.yellow || 0;
  if (yellowCount > 0) {
    const p = Math.min(SCORE_WEIGHTS.YELLOW_COOKIE_MAX, yellowCount * SCORE_WEIGHTS.YELLOW_COOKIE_EACH);
    score -= p;
    reasons.push({ key: 'score_reason_yellow_cookies', params: [String(yellowCount)], penalty: p });
  }

  const knownTrackers = (signals.thirdPartyDomains || []).filter((d) => Boolean(d.company));
  if (knownTrackers.length > 0) {
    const p = Math.min(
      SCORE_WEIGHTS.KNOWN_TRACKER_MAX,
      knownTrackers.length * SCORE_WEIGHTS.KNOWN_TRACKER_EACH
    );
    score -= p;
    reasons.push({ key: 'score_reason_trackers', params: [String(knownTrackers.length)], penalty: p });
  }

  const fp = signals.fingerprinting || {};
  if (fp.canvas > 0) {
    score -= SCORE_WEIGHTS.FP_CANVAS;
    reasons.push({ key: 'score_reason_fp_canvas', penalty: SCORE_WEIGHTS.FP_CANVAS });
  }
  if (fp.webgl > 0) {
    score -= SCORE_WEIGHTS.FP_WEBGL;
    reasons.push({ key: 'score_reason_fp_webgl', penalty: SCORE_WEIGHTS.FP_WEBGL });
  }
  if (fp.audio > 0) {
    score -= SCORE_WEIGHTS.FP_AUDIO;
    reasons.push({ key: 'score_reason_fp_audio', penalty: SCORE_WEIGHTS.FP_AUDIO });
  }
  if (fp.fonts > 0) {
    score -= SCORE_WEIGHTS.FP_FONTS;
    reasons.push({ key: 'score_reason_fp_fonts', penalty: SCORE_WEIGHTS.FP_FONTS });
  }
  if (fp.webrtc > 0) {
    score -= SCORE_WEIGHTS.FP_WEBRTC;
    reasons.push({ key: 'score_reason_fp_webrtc', penalty: SCORE_WEIGHTS.FP_WEBRTC });
  }

  const iframes = signals.hiddenIframes || 0;
  if (iframes > 0) {
    const p = Math.min(SCORE_WEIGHTS.HIDDEN_IFRAME_MAX, iframes * SCORE_WEIGHTS.HIDDEN_IFRAME_EACH);
    score -= p;
    reasons.push({ key: 'score_reason_hidden_iframes', params: [String(iframes)], penalty: p });
  }

  const popups = signals.popupAttempts || 0;
  if (popups > 0) {
    const p = Math.min(SCORE_WEIGHTS.POPUP_MAX, popups * SCORE_WEIGHTS.POPUP_EACH);
    score -= p;
    reasons.push({ key: 'score_reason_popups', params: [String(popups)], penalty: p });
  }

  const hops = Array.isArray(signals.redirectChain) ? signals.redirectChain.length : 0;
  if (hops > 3) {
    score -= SCORE_WEIGHTS.LONG_REDIRECT_CHAIN;
    reasons.push({
      key: 'score_reason_redirects',
      params: [String(hops)],
      penalty: SCORE_WEIGHTS.LONG_REDIRECT_CHAIN,
    });
  }

  if (signals.isHttp || (signals.insecureForms || 0) > 0) {
    score -= SCORE_WEIGHTS.INSECURE_HTTP;
    reasons.push({ key: 'score_reason_insecure_http', penalty: SCORE_WEIGHTS.INSECURE_HTTP });
  }

  if (signals.lookalikeOf) {
    score -= SCORE_WEIGHTS.LOOKALIKE_DOMAIN;
    reasons.push({
      key: 'score_reason_lookalike',
      params: [signals.lookalikeOf],
      penalty: SCORE_WEIGHTS.LOOKALIKE_DOMAIN,
    });
  }

  if ((signals.clipboardEvents || 0) > 0) {
    score -= SCORE_WEIGHTS.CLIPBOARD_HIJACK;
    reasons.push({ key: 'score_reason_clipboard', penalty: SCORE_WEIGHTS.CLIPBOARD_HIJACK });
  }

  if ((signals.riskyDownloadsNoGesture || 0) > 0) {
    score -= SCORE_WEIGHTS.RISKY_DOWNLOAD_NO_GESTURE;
    reasons.push({
      key: 'score_reason_risky_download',
      penalty: SCORE_WEIGHTS.RISKY_DOWNLOAD_NO_GESTURE,
    });
  }

  score = Math.max(0, Math.min(100, Math.round(score)));

  if (signals.isBadDomain) {
    score = Math.min(score, SCORE_WEIGHTS.BAD_DOMAIN_MAX_SCORE);
    reasons.unshift({ key: 'score_reason_bad_domain', penalty: 90 });
  }

  const verdict = score >= 80 ? 'safe' : score >= 50 ? 'caution' : 'risky';

  reasons.sort((a, b) => b.penalty - a.penalty);
  const topReasons = reasons.slice(0, 3);
  if (topReasons.length === 0) {
    topReasons.push({ key: 'score_reason_clean', penalty: 0 });
  }

  return { score, verdict, scoreReasons: topReasons };
}

/**
 * Compute a complete, read-only score breakdown using the exact SCORE_WEIGHTS
 * without changing calculateRiskScore(). Used by AI Security Analysis to explain
 * why a site received its exact PrivacyGuard score.
 * @param {Object} signals
 * @returns {{
 *   score: number,
 *   verdict: "safe"|"caution"|"risky",
 *   totalDeducted: number,
 *   clampedToBadDomain: boolean,
 *   deductions: Array<{id: string, key: string, params?: Array<string>, points: number, cap: number|null, rawCount: number}>,
 *   positives: Array<{id: string}>
 * }}
 */
export function getScoreBreakdown(signals = {}) {
  const deductions = [];
  const positives = [];

  const redCount = signals.counts?.red || 0;
  if (redCount > 0) {
    deductions.push({
      id: 'red_cookies',
      key: 'score_reason_red_cookies',
      params: [String(redCount)],
      points: Math.min(SCORE_WEIGHTS.RED_COOKIE_MAX, redCount * SCORE_WEIGHTS.RED_COOKIE_EACH),
      cap: SCORE_WEIGHTS.RED_COOKIE_MAX,
      rawCount: redCount,
    });
  } else {
    positives.push({ id: 'no_red_cookies' });
  }

  const yellowCount = signals.counts?.yellow || 0;
  if (yellowCount > 0) {
    deductions.push({
      id: 'yellow_cookies',
      key: 'score_reason_yellow_cookies',
      params: [String(yellowCount)],
      points: Math.min(SCORE_WEIGHTS.YELLOW_COOKIE_MAX, yellowCount * SCORE_WEIGHTS.YELLOW_COOKIE_EACH),
      cap: SCORE_WEIGHTS.YELLOW_COOKIE_MAX,
      rawCount: yellowCount,
    });
  }

  const knownTrackers = (signals.thirdPartyDomains || []).filter((d) => Boolean(d.company));
  if (knownTrackers.length > 0) {
    deductions.push({
      id: 'known_trackers',
      key: 'score_reason_trackers',
      params: [String(knownTrackers.length)],
      points: Math.min(SCORE_WEIGHTS.KNOWN_TRACKER_MAX, knownTrackers.length * SCORE_WEIGHTS.KNOWN_TRACKER_EACH),
      cap: SCORE_WEIGHTS.KNOWN_TRACKER_MAX,
      rawCount: knownTrackers.length,
    });
  } else {
    positives.push({ id: 'no_known_trackers' });
  }

  const fp = signals.fingerprinting || {};
  const fpMap = [
    ['fp_canvas', fp.canvas, 'score_reason_fp_canvas', SCORE_WEIGHTS.FP_CANVAS],
    ['fp_webgl', fp.webgl, 'score_reason_fp_webgl', SCORE_WEIGHTS.FP_WEBGL],
    ['fp_audio', fp.audio, 'score_reason_fp_audio', SCORE_WEIGHTS.FP_AUDIO],
    ['fp_fonts', fp.fonts, 'score_reason_fp_fonts', SCORE_WEIGHTS.FP_FONTS],
    ['fp_webrtc', fp.webrtc, 'score_reason_fp_webrtc', SCORE_WEIGHTS.FP_WEBRTC],
  ];
  let fpTotal = 0;
  for (const [id, val, key, weight] of fpMap) {
    if (Number(val || 0) > 0) {
      fpTotal++;
      deductions.push({ id, key, points: weight, cap: weight, rawCount: Number(val) });
    }
  }
  if (fpTotal === 0) positives.push({ id: 'no_fingerprinting' });

  const iframes = signals.hiddenIframes || 0;
  if (iframes > 0) {
    deductions.push({
      id: 'hidden_iframes',
      key: 'score_reason_hidden_iframes',
      params: [String(iframes)],
      points: Math.min(SCORE_WEIGHTS.HIDDEN_IFRAME_MAX, iframes * SCORE_WEIGHTS.HIDDEN_IFRAME_EACH),
      cap: SCORE_WEIGHTS.HIDDEN_IFRAME_MAX,
      rawCount: iframes,
    });
  } else {
    positives.push({ id: 'no_hidden_iframes' });
  }

  const popups = signals.popupAttempts || 0;
  if (popups > 0) {
    deductions.push({
      id: 'popups',
      key: 'score_reason_popups',
      params: [String(popups)],
      points: Math.min(SCORE_WEIGHTS.POPUP_MAX, popups * SCORE_WEIGHTS.POPUP_EACH),
      cap: SCORE_WEIGHTS.POPUP_MAX,
      rawCount: popups,
    });
  } else {
    positives.push({ id: 'no_popups' });
  }

  const hops = Array.isArray(signals.redirectChain) ? signals.redirectChain.length : 0;
  if (hops > 3) {
    deductions.push({
      id: 'long_redirects',
      key: 'score_reason_redirects',
      params: [String(hops)],
      points: SCORE_WEIGHTS.LONG_REDIRECT_CHAIN,
      cap: SCORE_WEIGHTS.LONG_REDIRECT_CHAIN,
      rawCount: hops,
    });
  }

  if (signals.isHttp || (signals.insecureForms || 0) > 0) {
    deductions.push({
      id: 'insecure_http',
      key: 'score_reason_insecure_http',
      points: SCORE_WEIGHTS.INSECURE_HTTP,
      cap: SCORE_WEIGHTS.INSECURE_HTTP,
      rawCount: (signals.isHttp ? 1 : 0) + (signals.insecureForms || 0),
    });
  } else {
    positives.push({ id: 'https_and_secure_forms' });
  }

  if (signals.lookalikeOf) {
    deductions.push({
      id: 'lookalike',
      key: 'score_reason_lookalike',
      params: [signals.lookalikeOf],
      points: SCORE_WEIGHTS.LOOKALIKE_DOMAIN,
      cap: SCORE_WEIGHTS.LOOKALIKE_DOMAIN,
      rawCount: 1,
    });
  }

  if ((signals.clipboardEvents || 0) > 0) {
    deductions.push({
      id: 'clipboard',
      key: 'score_reason_clipboard',
      points: SCORE_WEIGHTS.CLIPBOARD_HIJACK,
      cap: SCORE_WEIGHTS.CLIPBOARD_HIJACK,
      rawCount: signals.clipboardEvents,
    });
  }

  if ((signals.riskyDownloadsNoGesture || 0) > 0) {
    deductions.push({
      id: 'risky_download',
      key: 'score_reason_risky_download',
      points: SCORE_WEIGHTS.RISKY_DOWNLOAD_NO_GESTURE,
      cap: SCORE_WEIGHTS.RISKY_DOWNLOAD_NO_GESTURE,
      rawCount: signals.riskyDownloadsNoGesture,
    });
  }

  if (!signals.isBadDomain && !signals.lookalikeOf) {
    positives.push({ id: 'no_phishing_match' });
  }

  const rawTotalDeducted = deductions.reduce((sum, d) => sum + d.points, 0);
  const unclampedScore = Math.max(0, Math.min(100, Math.round(100 - rawTotalDeducted)));
  const clampedToBadDomain = Boolean(signals.isBadDomain);
  const score = clampedToBadDomain
    ? Math.min(unclampedScore, SCORE_WEIGHTS.BAD_DOMAIN_MAX_SCORE)
    : unclampedScore;

  if (clampedToBadDomain) {
    deductions.unshift({
      id: 'bad_domain',
      key: 'score_reason_bad_domain',
      points: Math.max(0, unclampedScore - score),
      cap: null,
      rawCount: 1,
    });
  }

  deductions.sort((a, b) => b.points - a.points);
  const verdict = score >= 80 ? 'safe' : score >= 50 ? 'caution' : 'risky';

  return {
    score,
    verdict,
    totalDeducted: 100 - score,
    clampedToBadDomain,
    deductions,
    positives,
  };
}

/**
 * Update the browser toolbar badge text and color for a specific tab.
 * @param {number} tabId
 * @param {number|null} score
 * @param {"safe"|"caution"|"risky"|"neutral"} verdict
 * @returns {Promise<void>}
 */
export async function updateTabBadge(tabId, score, verdict) {
  if (typeof tabId !== 'number' || tabId < 0) return;
  try {
    const text = typeof score === 'number' ? String(score) : '';
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({
      tabId,
      color: VERDICT_COLORS[verdict] || VERDICT_COLORS.neutral,
    });
    if (chrome.action.setBadgeTextColor) {
      await chrome.action.setBadgeTextColor({ tabId, color: '#FFFFFF' });
    }
  } catch (err) {
    // Tab may have closed before badge update completed
    console.debug('PrivacyGuard updateTabBadge skipped:', err?.message);
  }
}
