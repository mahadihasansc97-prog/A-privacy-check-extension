/**
 * @fileoverview Comprehensive AI-Powered Website Risk Explanation service for PrivacyGuard.
 * Explains WHY a website received its exact PrivacyGuard Risk Score (0-100) using
 * verified signals from the existing detection engine and SCORE_WEIGHTS.
 * Sends only minimal sanitized metadata to a configured HTTPS backend after explicit
 * user consent, and provides a full bilingual rule-based fallback.
 */

import { getScoreBreakdown } from './scoring.js';
import { getSettings, maskUrl } from './storage.js';

const AI_TIMEOUT_MS = 10000;
const SEVERITY_LEVELS = new Set(['critical', 'high', 'medium', 'low', 'informational']);

/**
 * Validate whether a backend URL is allowed (HTTPS, or localhost/127.0.0.1 for local dev).
 * @param {string} rawUrl
 * @returns {string|null}
 */
export function validateBackendUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    const isLocalDev =
      parsed.protocol === 'http:' &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
    if (parsed.protocol === 'https:' || isLocalDev) {
      return parsed.toString().replace(/\/+$/, '');
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Extract only sanitized, non-sensitive security metadata from a SiteReport + optional context.
 * Never includes cookie names/values, passwords, auth tokens, query strings, or browsing history.
 * @param {import('./storage.js').SiteReport|Object} report
 * @param {Object} [context={}]
 * @param {Object|null} [context.permissionsAudit=null]
 * @param {Array<Object>} [context.siteDownloads=[]]
 * @returns {Object}
 */
export function sanitizeReportForAi(report, context = {}) {
  if (!report || typeof report !== 'object') {
    return {
      website: 'unknown',
      url: '',
      scannedAt: null,
      score: 100,
      classification: 'safe',
      isWhitelisted: false,
      trackerUnblocked: false,
      cookieCounts: { green: 0, yellow: 0, red: 0 },
      cookieBreakdown: {
        available: false,
        essential: 0,
        analytics: 0,
        advertising: 0,
        preference: 0,
        unknown: 0,
        thirdParty: 0,
        missingSecure: 0,
        missingHttpOnlySession: 0,
      },
      thirdPartyCount: 0,
      knownTrackerCount: 0,
      trackerCompanies: [],
      hiddenIframes: 0,
      popupAttempts: 0,
      redirectHopCount: 0,
      isHttp: false,
      insecureForms: 0,
      fingerprintingSignals: [],
      clipboardEvents: 0,
      downloadCount: 0,
      riskyDownloadCount: 0,
      riskyDownloadsNoGesture: 0,
      riskyExtensions: [],
      permissionsRequested: [],
      contentSettings: null,
      storage: null,
      isBadDomain: false,
      lookalikeOf: null,
      scoreBreakdown: getScoreBreakdown({}),
    };
  }

  const cookies = Array.isArray(report.cookies) ? report.cookies : null;
  const cookieBreakdown = {
    available: Array.isArray(cookies),
    essential: 0,
    analytics: 0,
    advertising: 0,
    preference: 0,
    unknown: 0,
    thirdParty: 0,
    missingSecure: 0,
    missingHttpOnlySession: 0,
  };

  if (cookies) {
    for (const c of cookies) {
      const p = c?.purpose || 'unknown';
      if (p in cookieBreakdown) cookieBreakdown[p]++;
      else cookieBreakdown.unknown++;
      if (c?.isThirdParty) cookieBreakdown.thirdParty++;
      if (c && c.secure === false) cookieBreakdown.missingSecure++;
      if (Array.isArray(c?.reasons) && c.reasons.some((r) => r?.key === 'reason_missing_httponly_on_session_like')) {
        cookieBreakdown.missingHttpOnlySession++;
      }
    }
  }

  const tpList = Array.isArray(report.thirdPartyDomains) ? report.thirdPartyDomains : [];
  const knownCompanies = [...new Set(tpList.filter((d) => d.company).map((d) => String(d.company)))].slice(0, 8);
  const fp = report.fingerprinting || {};
  const fpActive = ['canvas', 'webgl', 'audio', 'fonts', 'webrtc'].filter((k) => Number(fp[k] || 0) > 0);
  const maskedOrigin = maskUrl(report.origin || (report.site ? `https://${report.site}` : ''));
  const isHttp = Boolean(report.isHttp || maskedOrigin.startsWith('http://'));

  const downloadsArr = Array.isArray(context.siteDownloads) ? context.siteDownloads : [];
  const riskyDownloads = downloadsArr.filter((d) => d.risky);
  const riskyExts = [...new Set(
    riskyDownloads
      .map((d) => {
        const m = String(d.filename || '').toLowerCase().match(/(\.[a-z0-9]{1,8})$/);
        return m ? m[1] : '';
      })
      .filter(Boolean)
  )];
  const riskyDownloadsNoGesture = riskyDownloads.filter((d) =>
    Array.isArray(d.reasons) && d.reasons.some((r) => /without a recent click/i.test(r))
  ).length;

  const counts = {
    green: Number(report.counts?.green || 0),
    yellow: Number(report.counts?.yellow || 0),
    red: Number(report.counts?.red || 0),
  };

  const breakdown = getScoreBreakdown({
    counts,
    thirdPartyDomains: tpList,
    fingerprinting: fp,
    hiddenIframes: Number(report.hiddenIframes || 0),
    popupAttempts: Number(report.popupAttempts || 0),
    redirectChain: Array.isArray(report.redirectChain) ? report.redirectChain : [],
    isHttp,
    insecureForms: Number(report.insecureForms || 0),
    isBadDomain: Boolean(report.isBadDomain),
    lookalikeOf: report.lookalikeOf ? String(report.lookalikeOf) : null,
    clipboardEvents: Number(report.clipboardEvents || 0),
    riskyDownloadsNoGesture,
  });

  return {
    website: String(report.site || 'unknown'),
    url: maskedOrigin,
    scannedAt: report.scannedAt || report.lastVisit || null,
    score: typeof report.score === 'number' ? report.score : breakdown.score,
    classification: ['safe', 'caution', 'risky'].includes(report.verdict) ? report.verdict : breakdown.verdict,
    isWhitelisted: Boolean(report.isWhitelisted),
    trackerUnblocked: Boolean(report.trackerUnblocked),
    cookieCounts: counts,
    cookieBreakdown,
    thirdPartyCount: tpList.length,
    knownTrackerCount: tpList.filter((d) => Boolean(d.company)).length,
    trackerCompanies: knownCompanies,
    hiddenIframes: Number(report.hiddenIframes || 0),
    popupAttempts: Number(report.popupAttempts || 0),
    redirectHopCount: Array.isArray(report.redirectChain) ? report.redirectChain.length : 0,
    isHttp,
    insecureForms: Number(report.insecureForms || 0),
    fingerprintingSignals: fpActive,
    clipboardEvents: Number(report.clipboardEvents || 0),
    downloadCount: downloadsArr.length || (Array.isArray(report.downloads) ? report.downloads.length : 0),
    riskyDownloadCount: riskyDownloads.length,
    riskyDownloadsNoGesture,
    riskyExtensions: riskyExts,
    permissionsRequested: Array.isArray(report.permissionsRequested)
      ? report.permissionsRequested.slice(0, 8).map(String)
      : [],
    contentSettings: context.permissionsAudit?.permissions || null,
    storage: report.storage && typeof report.storage === 'object'
      ? {
          localStorageKeys: Number(report.storage.localStorageKeys || 0),
          sessionStorageKeys: Number(report.storage.sessionStorageKeys || 0),
          indexedDbDatabases: Number(report.storage.indexedDbDatabases || 0),
        }
      : null,
    isBadDomain: Boolean(report.isBadDomain),
    lookalikeOf: report.lookalikeOf ? String(report.lookalikeOf) : null,
    scoreBreakdown: breakdown,
  };
}

function getContributionLabel(d, bn) {
  switch (d.id) {
    case 'red_cookies':
      return bn ? `${d.rawCount}টি লাল/ট্র্যাকিং কুকি` : `${d.rawCount} tracking/red cookie(s)`;
    case 'yellow_cookies':
      return bn ? `${d.rawCount}টি হলুদ/নজরদারি কুকি` : `${d.rawCount} analytics/watch cookie(s)`;
    case 'known_trackers':
      return bn ? `${d.rawCount}টি পরিচিত তৃতীয় পক্ষের ট্র্যাকার` : `${d.rawCount} known third-party tracker(s)`;
    case 'fp_canvas':
      return bn ? 'Canvas ফিঙ্গারপ্রিন্টিং সংকেত' : 'Canvas fingerprinting probe';
    case 'fp_webgl':
      return bn ? 'WebGL হার্ডওয়্যার যাচাই' : 'WebGL hardware probe';
    case 'fp_audio':
      return bn ? 'Audio ফিঙ্গারপ্রিন্টিং সংকেত' : 'AudioContext fingerprinting probe';
    case 'fp_fonts':
      return bn ? 'ফন্ট তালিকা পরীক্ষা' : 'Font enumeration probe';
    case 'fp_webrtc':
      return bn ? 'WebRTC আইপি যাচাই' : 'WebRTC IP probe';
    case 'hidden_iframes':
      return bn ? `${d.rawCount}টি লুকানো আইফ্রেম` : `${d.rawCount} hidden iframe(s)`;
    case 'popups':
      return bn ? `${d.rawCount}টি অযাচিত পপ-আপ চেষ্টা` : `${d.rawCount} unrequested popup attempt(s)`;
    case 'long_redirects':
      return bn ? `দীর্ঘ রিডাইরেক্ট চেইন (${d.rawCount} ধাপ)` : `Long redirect chain (${d.rawCount} hops)`;
    case 'insecure_http':
      return bn ? 'অনিরাপদ HTTP সংযোগ বা ফর্ম' : 'Unencrypted HTTP page or insecure form';
    case 'lookalike':
      return bn ? `ছদ্মবেশী ডোমেইন (${d.params?.[0] || ''})` : `Look-alike domain (${d.params?.[0] || ''})`;
    case 'clipboard':
      return bn ? 'ক্লিপবোর্ড পরিবর্তন' : 'Unexpected clipboard modification';
    case 'risky_download':
      return bn ? 'ক্লিক ছাড়া ঝুঁকিপূর্ণ ডাউনলোড' : 'Risky download without user gesture';
    case 'bad_domain':
      return bn ? 'অফলাইন ম্যালওয়্যার/ফিশিং তালিকাভুক্ত' : 'Matched offline malware/phishing list';
    default:
      return d.id;
  }
}

function getPositiveLabels(positives, meta, bn) {
  const out = [];
  const ids = new Set((positives || []).map((p) => p.id));
  if (ids.has('https_and_secure_forms')) {
    out.push(bn ? 'এনক্রিপ্টেড HTTPS সংযোগ ও কোনো অনিরাপদ ফর্ম পাওয়া যায়নি' : 'Encrypted HTTPS connection with no insecure forms detected');
  }
  if (ids.has('no_phishing_match')) {
    out.push(bn ? 'অফলাইন ফিশিং/ম্যালওয়্যার তালিকা বা ছদ্মবেশী ডোমেইনের সাথে মেলেনি' : 'No match on offline phishing/malware list and no look-alike domain flags');
  }
  if (ids.has('no_red_cookies')) {
    out.push(bn ? 'কোনো লাল ট্র্যাকিং কুকি পাওয়া যায়নি' : 'Zero red tracking cookies observed');
  }
  if (ids.has('no_known_trackers')) {
    out.push(bn ? 'পরিচিত কোনো তৃতীয় পক্ষের ট্র্যাকার শনাক্ত হয়নি' : 'No known third-party tracker companies observed');
  }
  if (ids.has('no_fingerprinting')) {
    out.push(bn ? 'কোনো ব্রাউজার ফিঙ্গারপ্রিন্টিং সংকেত ধরা পড়েনি' : 'No browser fingerprinting API probes detected');
  }
  if (ids.has('no_hidden_iframes') && ids.has('no_popups')) {
    out.push(bn ? 'কোনো লুকানো আইফ্রেম বা অযাচিত পপ-আপ পাওয়া যায়নি' : 'No hidden iframes or unrequested popup attempts detected');
  }
  if (meta.isWhitelisted) {
    out.push(bn ? 'আপনি এই সাইটটিকে বিশ্বস্ত (Whitelist) হিসেবে চিহ্নিত করেছেন' : 'Marked by you as a Trusted Site (protected from auto-cleanup)');
  }
  return out;
}

/**
 * Generate a complete, strictly evidence-based 12-section explanation report.
 * @param {Object} meta Sanitized metadata from sanitizeReportForAi
 * @param {"en"|"bn"} lang
 * @param {"simple"|"expert"} mode
 * @returns {Object}
 */
export function buildRuleBasedExplanation(meta, lang = 'en', mode = 'simple') {
  const bn = lang === 'bn';
  const expert = mode === 'expert';
  const sb = meta.scoreBreakdown || getScoreBreakdown(meta);
  const findings = [];
  const recommendations = new Set();
  const unavailableSignals = [];

  // Identify untested / unavailable signals honestly
  unavailableSignals.push(
    bn
      ? 'Mixed content (HTTPS পাতায় HTTP রিসোর্স) আলাদাভাবে শনাক্ত করা হয় না—শুধু পাতার প্রোটোকল ও ফর্ম যাচাই করা হয়।'
      : 'Mixed content (individual subresource HTTP warnings) is not separately flagged; only top-level HTTP and form actions are checked.'
  );
  if (!meta.contentSettings) {
    unavailableSignals.push(
      bn
        ? 'ব্রাউজার contentSettings অনুমতি এই দৃশ্যে পাওয়া যায়নি (সক্রিয় ট্যাব বা Dashboard Permissions থেকে দেখা যায়)।'
        : 'Saved browser contentSettings permissions were not queried for this view (check active tab or Dashboard Permissions).'
    );
  } else {
    unavailableSignals.push(
      bn
        ? 'Clipboard অনুমতি Chrome contentSettings API দিয়ে পড়া যায় না।'
        : 'Clipboard permission state cannot be enumerated via Chrome contentSettings API.'
    );
  }
  if (!meta.cookieBreakdown?.available) {
    unavailableSignals.push(
      bn
        ? 'ঐতিহাসিক সাইট সারাংশে বিস্তারিত কুকি অ্যাট্রিবিউট (Secure/HttpOnly) সংরক্ষিত থাকে না।'
        : 'Detailed per-cookie attributes (Secure/HttpOnly) are unavailable on historical summaries.'
    );
  }

  // Build evidence-backed findings with 5-level severity
  if (meta.isBadDomain) {
    findings.push({
      title: bn ? 'অফলাইন ম্যালওয়্যার/ফিশিং তালিকাভুক্ত সাইট' : 'Offline Malware/Phishing Blocklist Match',
      evidence: bn
        ? `${meta.website} অফলাইন URLhaus/Phishing তালিকায় মিলেছে (স্কোর সর্বোচ্চ ${sb.score}/100-এ সীমাবদ্ধ)।`
        : `${meta.website} matched the bundled offline threat list, capping the risk score at <= 10.`,
      severity: 'critical',
      whyItMatters: bn
        ? 'এই ধরনের ডোমেইন ক্ষতিকর ফাইল বা ভুয়া লগইন পেজ হোস্ট করার জন্য পরিচিত।'
        : 'Domains on this blocklist have been reported for hosting phishing or malware.',
      consequence: bn
        ? 'অ্যাকাউন্ট তথ্য চুরি বা ডিভাইসে ক্ষতিকর ফাইল ডাউনলোডের উচ্চ ঝুঁকি রয়েছে।'
        : 'High risk of credential theft or malicious file downloads if you interact with the site.',
      recommendation: bn
        ? 'অবিলম্বে পাতাটি বন্ধ করুন এবং কোনো পাসওয়ার্ড বা ব্যক্তিগত তথ্য দেবেন না।'
        : 'Leave this site immediately and do not enter passwords, OTPs, or payment details.',
    });
    recommendations.add(bn ? 'অবিলম্বে এই সাইট ত্যাগ করুন এবং কোনো তথ্য দেবেন না।' : 'Close this website immediately and avoid entering any credentials or personal information.');
  }

  if (meta.lookalikeOf) {
    findings.push({
      title: bn ? `নকল বা ছদ্মবেশী ডোমেইন (${meta.lookalikeOf})` : `Look-alike Domain (${meta.lookalikeOf})`,
      evidence: bn
        ? `${meta.website}-এর নাম "${meta.lookalikeOf}"-এর সাথে প্রায় মিলে যায় (টাইপোস্কোয়াটিং)।`
        : `Hostname "${meta.website}" closely resembles "${meta.lookalikeOf}" (typosquatting heuristic).`,
      severity: 'critical',
      whyItMatters: bn
        ? 'হামলাকারীরা পরিচিত ব্যাংকের বা সেবার নামের কাছাকাছি বানান দিয়ে ব্যবহারকারীদের বিভ্রান্ত করে।'
        : 'Attackers register look-alike spellings to trick visitors into believing they are on a legitimate service.',
      consequence: bn
        ? 'আসল সেবা ভেবে লগইন করলে পাসওয়ার্ড বা আর্থিক তথ্য বেহাত হতে পারে।'
        : 'Entering login or financial credentials here may hand them to an impersonator.',
      recommendation: bn
        ? 'অ্যাড্রেস বারের বানান যাচাই করুন এবং অফিশিয়াল বুকমার্ক ব্যবহার করুন।'
        : 'Verify the exact domain spelling and navigate via your own official bookmark instead.',
    });
    recommendations.add(bn ? `আসল "${meta.lookalikeOf}" ঠিকানাটি বানানসহ যাচাই করুন।` : `Double-check the official "${meta.lookalikeOf}" URL before signing in.`);
  }

  if (meta.isHttp || meta.insecureForms > 0) {
    findings.push({
      title: bn ? 'অনিরাপদ HTTP সংযোগ বা ফর্ম' : 'Unencrypted HTTP Connection or Insecure Form',
      evidence: bn
        ? `HTTPS ব্যবহার: ${meta.isHttp ? 'না (HTTP)' : 'হ্যাঁ'}, অনিরাপদ/ক্রস-ডোমেইন ফর্ম: ${meta.insecureForms}টি।`
        : `Protocol: ${meta.isHttp ? 'HTTP (unencrypted)' : 'HTTPS'}, insecure/cross-site forms detected: ${meta.insecureForms}.`,
      severity: 'high',
      whyItMatters: bn
        ? 'HTTP সংযোগে পাঠানো তথ্য এনক্রিপ্টেড থাকে না এবং ক্রস-সাইট ফর্ম তথ্য অন্য ডোমেইনে পাঠাতে পারে।'
        : 'Unencrypted HTTP traffic is not protected in transit, and cross-site forms transmit inputs to another domain.',
      consequence: bn
        ? 'নেটওয়ার্কে থাকা কেউ তথ্য দেখতে বা পরিবর্তন করতে পারে।'
        : 'Passwords or personal inputs sent over HTTP could be intercepted on public or shared networks.',
      recommendation: bn
        ? 'এই পাতায় পাসওয়ার্ড, কার্ড নম্বর বা সংবেদনশীল তথ্য দেওয়া থেকে বিরত থাকুন।'
        : 'Do not submit passwords, banking details, or sensitive data on this page.',
    });
    recommendations.add(bn ? 'অ-এনক্রিপ্টেড পাতায় কোনো সংবেদনশীল বা লগইন তথ্য দেবেন না।' : 'Avoid entering sensitive information or passwords on unencrypted/insecure forms.');
  }

  if (meta.riskyDownloadCount > 0) {
    findings.push({
      title: bn ? `ঝুঁকিপূর্ণ ডাউনলোড (${meta.riskyDownloadCount}টি)` : `Suspicious Download Activity (${meta.riskyDownloadCount})`,
      evidence: bn
        ? `${meta.riskyDownloadCount}টি ঝুঁকিপূর্ণ ডাউনলোড (${meta.riskyExtensions.join(', ') || 'ফাইল'}), ক্লিক ছাড়া শুরু: ${meta.riskyDownloadsNoGesture}টি।`
        : `${meta.riskyDownloadCount} risky download(s) observed (${meta.riskyExtensions.join(', ') || 'flagged file'}), ${meta.riskyDownloadsNoGesture} started without a recent click.`,
      severity: meta.riskyDownloadsNoGesture > 0 ? 'high' : 'medium',
      whyItMatters: bn
        ? 'স্বয়ংক্রিয় বা নির্বাহযোগ্য ফাইল (.exe, .bat ইত্যাদি) সিস্টেমের জন্য ক্ষতিকর হতে পারে।'
        : 'Unexpected or executable downloads can introduce unwanted software if opened.',
      consequence: bn
        ? 'ফাইলটি চালু করলে ডিভাইসের নিরাপত্তা বিঘ্নিত হতে পারে।'
        : 'Running an unverified downloaded executable could compromise your device.',
      recommendation: bn
        ? 'অপরিচিত সাইট থেকে আসা ডাউনলোড বাতিল ও ডিলিট করুন।'
        : 'Cancel and delete unrequested or unexpected downloads unless you trust the source.',
    });
    recommendations.add(bn ? 'অযাচিত ডাউনলোড কখনোই ওপেন বা রান করবেন না।' : 'Do not open unexpected downloaded files from unfamiliar websites.');
  }

  if (meta.clipboardEvents > 0) {
    findings.push({
      title: bn ? 'অস্বাভাবিক ক্লিপবোর্ড পরিবর্তন' : 'Unexpected Clipboard Modification',
      evidence: bn
        ? `আপনার স্বাভাবিক কপি প্রক্রিয়ার বাইরে ${meta.clipboardEvents}টি ক্লিপবোর্ড পরিবর্তন শনাক্ত হয়েছে।`
        : `Observed ${meta.clipboardEvents} clipboard write or copy-hijack event(s) without expected user interaction.`,
      severity: 'high',
      whyItMatters: bn
        ? 'ক্ষতিকর স্ক্রিপ্ট কপি করা লেখা বা পেমেন্ট ঠিকানা বদলে দিতে পারে।'
        : 'Scripts can silently alter what is copied to your clipboard before you paste.',
      consequence: bn
        ? 'ভুল ঠিকানা বা কমান্ড পেস্ট হওয়ার ঝুঁকি থাকে।'
        : 'Pasted wallet addresses, links, or commands could be silently replaced.',
      recommendation: bn
        ? 'পেস্ট করার পর লেখাটি ঠিক আছে কি না যাচাই করে নিন।'
        : 'Always verify pasted text before submitting transactions or commands.',
    });
    recommendations.add(bn ? 'এই সাইট থেকে কিছু কপি করে পেস্ট করার আগে যাচাই করুন।' : 'Verify any text copied from this site before pasting it elsewhere.');
  }

  if (meta.cookieCounts.red > 0 || meta.knownTrackerCount > 0) {
    const companyNote = meta.trackerCompanies.length
      ? ` (${meta.trackerCompanies.slice(0, expert ? 6 : 3).join(', ')})`
      : '';
    findings.push({
      title: bn ? 'ট্র্যাকিং কুকি ও তৃতীয় পক্ষের ট্র্যাকার' : 'Tracking Cookies & Third-Party Trackers',
      evidence: bn
        ? `${meta.cookieCounts.red}টি লাল কুকি এবং ${meta.thirdPartyCount}টি বাইরের ডোমেইনের মধ্যে ${meta.knownTrackerCount}টি পরিচিত ট্র্যাকার${companyNote}।`
        : `${meta.cookieCounts.red} red tracking cookie(s); ${meta.thirdPartyCount} third-party domain(s) contacted including ${meta.knownTrackerCount} known tracker(s)${companyNote}.`,
      severity: meta.cookieCounts.red >= 6 || meta.knownTrackerCount >= 6 ? 'high' : 'medium',
      whyItMatters: bn
        ? 'তৃতীয় পক্ষের কুকি ও ট্র্যাকার একাধিক ওয়েবসাইট জুড়ে আপনার ভিজিট ও আগ্রহ চিহ্নিত করে।'
        : 'Cross-site trackers and advertising cookies build a profile of pages you visit across different sites.',
      consequence: bn
        ? 'আপনার ব্রাউজিং অভ্যাস বিজ্ঞাপন ও বিশ্লেষণ নেটওয়ার্কের সাথে শেয়ার হতে পারে।'
        : 'Your browsing habits across unrelated websites may be linked together for targeted advertising.',
      recommendation: bn
        ? 'পপ-আপ থেকে "লাল কুকি মুছুন" ব্যবহার করতে পারেন অথবা অপশন থেকে ট্র্যাকার ব্লকিং চালু করতে পারেন।'
        : 'You may clean red tracking cookies using the popup button or enable tracker blocking in Options.',
    });
    recommendations.add(bn ? 'প্রয়োজন না হলে লাল ট্র্যাকিং কুকি মুছে ফেলুন (লগইন কুকি সুরক্ষিত থাকে)।' : 'Consider removing red tracking cookies via the popup (essential login cookies stay protected).');
  } else if (meta.cookieCounts.yellow > 0) {
    findings.push({
      title: bn ? 'অ্যানালিটিক্স বা দীর্ঘমেয়াদি কুকি' : 'Analytics or Long-Lived Cookies',
      evidence: bn
        ? `${meta.cookieCounts.yellow}টি হলুদ কুকি পাওয়া গেছে (অ্যানালিটিক্স বা পছন্দ সংরক্ষণের জন্য)।`
        : `${meta.cookieCounts.yellow} yellow cookie(s) observed (analytics, preferences, or >1 year lifetime).`,
      severity: 'low',
      whyItMatters: bn
        ? 'এই কুকিগুলো সাধারণত সাইটের ভিজিটর সংখ্যা বা আপনার সেটিংস দীর্ঘদিন মনে রাখে।'
        : 'Analytics and long-lived cookies persist across sessions to measure traffic or remember choices.',
      consequence: bn
        ? 'গোপনীয়তায় সীমিত প্রভাব ফেলে তবে দীর্ঘদিন ডেটা ধরে রাখে।'
        : 'Moderate persistence of browsing preferences or site analytics identifiers.',
      recommendation: bn
        ? 'সাধারণত নিরাপদ; চাইলে পপ-আপ থেকে আলাদা কুকি দেখে নিতে পারেন।'
        : 'Generally low risk; inspect individual cookies in the popup if you prefer minimal storage.',
    });
  }

  if (meta.fingerprintingSignals.length > 0) {
    findings.push({
      title: bn ? 'ব্রাউজার ফিঙ্গারপ্রিন্টিং সংকেত' : 'Browser Fingerprinting Indicators',
      evidence: bn
        ? `শনাক্তকৃত API: ${meta.fingerprintingSignals.join(', ')}।`
        : `Observed probing via ${meta.fingerprintingSignals.join(', ')}.`,
      severity: meta.fingerprintingSignals.length >= 2 ? 'high' : 'medium',
      whyItMatters: bn
        ? 'গ্রাফিক্স, অডিও বা ফন্টের তথ্য মিলিয়ে কুকি ছাড়াই আপনার ব্রাউজার শনাক্ত করা যায়।'
        : 'Sites can combine subtle browser/hardware traits to recognize your device even after cookies are cleared.',
      consequence: bn
        ? 'কুকি মুছে ফেললেও ব্রাউজারের স্বতন্ত্র পরিচয় তৈরি হতে পারে।'
        : 'Enables cross-session identification without relying on stored cookies.',
      recommendation: bn
        ? 'অপরিচিত সাইটে সংবেদনশীল কাজ এড়িয়ে চলুন এবং ট্র্যাকার ব্লকিং বিবেচনা করুন।'
        : 'Use caution on unfamiliar sites that probe multiple device APIs and consider tracker blocking.',
    });
    recommendations.add(bn ? 'একাধিক ফিঙ্গারপ্রিন্টিং সংকেত থাকা অপরিচিত সাইটে সতর্ক থাকুন।' : 'Browse cautiously when a site probes multiple browser fingerprinting APIs.');
  }

  if (meta.hiddenIframes > 0 || meta.popupAttempts > 0 || meta.redirectHopCount > 3) {
    const parts = [];
    if (meta.hiddenIframes > 0) parts.push(bn ? `${meta.hiddenIframes}টি লুকানো আইফ্রেম` : `${meta.hiddenIframes} hidden iframe(s)`);
    if (meta.popupAttempts > 0) parts.push(bn ? `${meta.popupAttempts}টি অযাচিত পপ-আপ` : `${meta.popupAttempts} unrequested popup(s)`);
    if (meta.redirectHopCount > 3) parts.push(bn ? `${meta.redirectHopCount} ধাপের রিডাইরেক্ট` : `${meta.redirectHopCount}-hop redirect chain`);

    findings.push({
      title: bn ? 'লুকানো কাঠামো বা পটভূমি আচরণ' : 'Hidden Page Structure or Redirect Behaviour',
      evidence: parts.join(', '),
      severity: meta.hiddenIframes >= 3 || meta.popupAttempts >= 2 ? 'high' : 'medium',
      whyItMatters: bn
        ? 'অদৃশ্য ফ্রেম, অযাচিত পপ-আপ বা দীর্ঘ রিডাইরেক্ট সাধারণত বিজ্ঞাপন নেটওয়ার্ক বা গোপন ট্র্যাকিংয়ের সাথে যুক্ত থাকে।'
        : 'Invisible frames, unrequested popups, and multi-hop redirects often route traffic through ad or tracking intermediaries.',
      consequence: bn
        ? 'অপ্রত্যাশিত ট্যাব খোলা বা অতিরিক্ত তৃতীয় পক্ষের কাছে রেফারেল তথ্য যাওয়ার ঝুঁকি থাকে।'
        : 'May expose visit metadata to intermediate domains or trigger unwanted popups.',
      recommendation: bn
        ? 'পপ-আপ ব্লক আছে কি না নিশ্চিত করুন এবং অপ্রয়োজনীয় রিডাইরেক্ট এড়িয়ে চলুন।'
        : 'Ensure browser pop-ups remain blocked for this site and avoid clicking suspicious overlays.',
    });
  }

  // Cookie security attribute note (informational/low if missing Secure/HttpOnly observed)
  if (meta.cookieBreakdown?.available && (meta.cookieBreakdown.missingSecure > 0 || meta.cookieBreakdown.missingHttpOnlySession > 0)) {
    findings.push({
      title: bn ? 'কুকি নিরাপত্তা অ্যাট্রিবিউট সতর্কতা' : 'Cookie Security Attribute Observations',
      evidence: bn
        ? `Secure ফ্ল্যাগ নেই: ${meta.cookieBreakdown.missingSecure}টি কুকিতে; সেশন-সদৃশ কিন্তু HttpOnly নেই: ${meta.cookieBreakdown.missingHttpOnlySession}টিতে।`
        : `${meta.cookieBreakdown.missingSecure} cookie(s) lack the Secure flag; ${meta.cookieBreakdown.missingHttpOnlySession} session-like cookie(s) lack HttpOnly.`,
      severity: meta.cookieBreakdown.missingHttpOnlySession > 0 ? 'medium' : 'low',
      whyItMatters: bn
        ? 'Secure ও HttpOnly ফ্ল্যাগ কুকিকে অনিরাপদ সংযোগ ও JavaScript স্ক্রিপ্টের অ্যাক্সেস থেকে রক্ষা করে।'
        : 'Secure keeps cookies off unencrypted HTTP, while HttpOnly prevents page JavaScript from reading session cookies.',
      consequence: bn
        ? 'তৃতীয় পক্ষের কোনো স্ক্রিপ্ট থাকলে সেশন-সদৃশ কুকি পড়ার ঝুঁকি বাড়তে পারে।'
        : 'Session-like cookies without HttpOnly could be read by scripts running on the page.',
      recommendation: bn
        ? 'গুরুত্বপূর্ণ অ্যাকাউন্ট হলে ব্যবহারের পর লগআউট করুন।'
        : 'Sign out after sensitive sessions if cookie protections are weak.',
    });
  }

  // Permissions check finding
  const grantedPerms = meta.contentSettings
    ? Object.entries(meta.contentSettings).filter(([, val]) => val === 'allow').map(([k]) => k)
    : [];
  if (grantedPerms.length > 0 || meta.permissionsRequested.length > 0) {
    findings.push({
      title: bn ? 'সাইট অনুমতি (Permissions) পর্যবেক্ষণ' : 'Website Permission Exposure',
      evidence: bn
        ? `অনুমোদিত (Allow): ${grantedPerms.join(', ') || 'নেই'}; পাতাটি যাচাই/অনুরোধ করেছে: ${meta.permissionsRequested.join(', ') || 'নেই'}।`
        : `Allowed permissions: ${grantedPerms.join(', ') || 'none observed'}; requested/checked by page: ${meta.permissionsRequested.join(', ') || 'none'}.`,
      severity: grantedPerms.some((p) => ['camera', 'microphone', 'location'].includes(p)) ? 'medium' : 'low',
      whyItMatters: bn
        ? 'ক্যামেরা, মাইক্রোফোন বা লোকেশন অনুমতি অপ্রয়োজনে খোলা থাকলে গোপনীয়তা ক্ষুণ্ন হতে পারে।'
        : 'Sensitive device permissions should only remain allowed on sites that clearly need them.',
      consequence: bn
        ? 'সাইটটি পরবর্তীতে আপনার অনুমতি দেওয়া সেন্সর বা নোটিফিকেশন ব্যবহার করতে পারবে।'
        : 'Granted permissions persist across visits until reset.',
      recommendation: bn
        ? 'Dashboard → Permissions ট্যাবে গিয়ে অপ্রয়োজনীয় অনুমতি রিসেট করুন।'
        : 'Review granted permissions in Dashboard → Permissions and reset any you no longer need.',
    });
    recommendations.add(bn ? 'Dashboard → Permissions থেকে ক্যামেরা/লোকেশন/নোটিফিকেশন অনুমতি যাচাই করুন।' : 'Review and reset unnecessary site permissions in Dashboard → Permissions.');
  }

  if (findings.length === 0) {
    findings.push({
      title: bn ? 'কোনো সন্দেহজনক সংকেত পাওয়া যায়নি' : 'No Suspicious Signals Observed',
      evidence: bn
        ? `${meta.website}-এ লাল কুকি, পরিচিত ট্র্যাকার, লুকানো আইফ্রেম বা ফিঙ্গারপ্রিন্টিং পাওয়া যায়নি।`
        : `Zero red cookies, known trackers, hidden iframes, or fingerprinting probes observed on ${meta.website}.`,
      severity: 'informational',
      whyItMatters: bn
        ? 'পর্যবেক্ষণকৃত তথ্য অনুযায়ী সাইটটি শান্ত ও গোপনীয়তা-বান্ধব আচরণ করছে।'
        : 'Observable browser telemetry shows minimal data collection.',
      consequence: bn ? 'সাধারণ ব্রাউজিংয়ের জন্য কোনো তাৎক্ষণিক ঝুঁকি দেখা যায়নি।' : 'No immediate privacy or security concern detected.',
      recommendation: bn ? 'স্বাভাবিকভাবে ব্রাউজ করতে পারেন।' : 'No special action required.',
    });
  }

  // Score explanation
  const score = meta.score;
  const classification = meta.classification;
  const scoreMeaning =
    classification === 'safe'
      ? bn
        ? `${score}/100 মানে নিরাপদ (Safe: ৮০–১০০)—পর্যবেক্ষণকৃত ঝুঁকি খুবই কম।`
        : `${score}/100 falls in the Safe band (80–100): observed tracking and security risks are low.`
      : classification === 'caution'
      ? bn
        ? `${score}/100 মানে সতর্কতা (Caution: ৫০–৭৯)—একাধিক ট্র্যাকিং বা নজরদারির আচরণ ধরা পড়েছে।`
        : `${score}/100 falls in the Caution band (50–79): moderate tracking or privacy-affecting behaviours were detected.`
      : bn
      ? `${score}/100 মানে ঝুঁকিপূর্ণ (Risky: ০–৪৯)—উচ্চ মাত্রার ট্র্যাকিং বা গুরুতর নিরাপত্তা সংকেত পাওয়া গেছে।`
      : `${score}/100 falls in the Risky band (0–49): significant tracking or high-risk security indicators were detected.`;

  const contributions = sb.deductions.map((d) => ({
    id: d.id,
    label: getContributionLabel(d, bn),
    pointsDeducted: d.points,
    cap: d.cap,
  }));

  const positives = getPositiveLabels(sb.positives, meta, bn);

  const whyAssigned =
    contributions.length === 0
      ? bn
        ? `PrivacyGuard ১০০ থেকে শুরু করে কোনো শাস্তিমূলক সংকেত না পাওয়ায় ${score}/100 স্কোর দিয়েছে।`
        : `PrivacyGuard starts every site at 100. No penalty triggers were observed, keeping the score at ${score}/100.`
      : bn
      ? `PrivacyGuard ১০০ থেকে শুরু করে শনাক্তকৃত সংকেত অনুযায়ী মোট ${sb.totalDeducted} পয়েন্ট কেটেছে${sb.clampedToBadDomain ? ' (এবং বিপজ্জনক ডোমেইন তালিকার কারণে স্কোর <= ১০ করা হয়েছে)' : ''}। সবচেয়ে বড় প্রভাব ফেলেছে: ${contributions.slice(0, 2).map((c) => `${c.label} (-${c.pointsDeducted})`).join(', ')}।`
      : `PrivacyGuard starts at 100 and deducted ${sb.totalDeducted} point(s) based on verified signals${sb.clampedToBadDomain ? ' (clamped to <= 10 due to offline blocklist match)' : ''}. Largest deductions: ${contributions.slice(0, 2).map((c) => `${c.label} (-${c.pointsDeducted})`).join(', ')}.`;

  const scoreSensitivity =
    contributions.length === 0
      ? bn
        ? 'তৃতীয় পক্ষের ট্র্যাকার, লাল কুকি বা লুকানো ফ্রেম যুক্ত হলে স্কোর কমবে।'
        : 'The score would drop if third-party trackers, red cookies, hidden iframes, or insecure forms appeared.'
      : bn
      ? `স্কোর বাড়াতে পারে: ${meta.cookieCounts.red > 0 ? 'লাল ট্র্যাকিং কুকি কমানো বা ট্র্যাকার ব্লকিং চালু করা' : 'সতর্কতামূলক আচরণ কমানো'}। স্কোর আরও কমতে পারে যদি অযাচিত পপ-আপ, ফিঙ্গারপ্রিন্টিং বা অনিরাপদ ফর্ম যোগ হয়।`
      : `What could improve the score: ${meta.cookieCounts.red > 0 || meta.knownTrackerCount > 0 ? 'reducing red tracking cookies or blocking third-party trackers' : 'resolving the flagged behaviours above'}. Adding fingerprinting, hidden iframes, or HTTP forms would lower it further.`;

  // Domain-level severity assessments
  const highestSeverity = (list, fallback = 'low') => {
    const order = ['critical', 'high', 'medium', 'low', 'informational'];
    for (const lvl of order) {
      if (list.some((f) => f.severity === lvl)) return lvl;
    }
    return fallback;
  };

  const assessments = {
    overallPrivacyRisk: classification === 'risky' ? (meta.isBadDomain || meta.lookalikeOf ? 'critical' : 'high') : classification === 'caution' ? 'medium' : 'low',
    trackingAndDataCollection: meta.cookieCounts.red >= 6 || meta.knownTrackerCount >= 6 ? 'high' : meta.cookieCounts.red > 0 || meta.knownTrackerCount > 0 ? 'medium' : meta.cookieCounts.yellow > 0 ? 'low' : 'informational',
    connectionSecurity: meta.isHttp || meta.insecureForms > 0 ? 'high' : 'informational',
    suspiciousBehaviour: meta.clipboardEvents > 0 || meta.fingerprintingSignals.length >= 2 ? 'high' : meta.hiddenIframes > 0 || meta.popupAttempts > 0 || meta.redirectHopCount > 3 || meta.fingerprintingSignals.length > 0 ? 'medium' : 'informational',
    permissionExposure: grantedPerms.some((p) => ['camera', 'microphone', 'location'].includes(p)) ? 'medium' : meta.permissionsRequested.length > 0 || grantedPerms.length > 0 ? 'low' : 'informational',
    phishingAndDownloadRisk: meta.isBadDomain || meta.lookalikeOf ? 'critical' : meta.riskyDownloadCount > 0 ? 'high' : 'informational',
  };

  if (recommendations.size === 0) {
    recommendations.add(
      bn
        ? 'এই মুহূর্তে কোনো জরুরি পদক্ষেপের প্রয়োজন নেই; নিরাপদ ব্রাউজিং বজায় রাখতে PrivacyGuard চালু রাখুন।'
        : 'No urgent action needed; keep PrivacyGuard active and continue normal browsing.'
    );
  }

  const majorConcerns = findings
    .filter((f) => ['critical', 'high', 'medium'].includes(f.severity))
    .map((f) => `${f.title}: ${f.evidence}`);

  const cb = meta.cookieBreakdown || {};
  const cookieAndTracker = {
    essentialCount: cb.available ? cb.essential : meta.cookieCounts.green,
    analyticsCount: cb.available ? cb.analytics : 0,
    advertisingCount: cb.available ? cb.advertising : meta.cookieCounts.red,
    preferenceCount: cb.available ? cb.preference : 0,
    unknownCount: cb.available ? cb.unknown : meta.cookieCounts.yellow,
    thirdPartyCookieCount: cb.available ? cb.thirdParty : 0,
    missingSecureCount: cb.available ? cb.missingSecure : 0,
    missingHttpOnlySessionCount: cb.available ? cb.missingHttpOnlySession : 0,
    thirdPartyDomainCount: meta.thirdPartyCount,
    knownTrackerCount: meta.knownTrackerCount,
    trackerCompanies: meta.trackerCompanies,
    summary: bn
      ? `কুকি: ${meta.cookieCounts.green} সবুজ, ${meta.cookieCounts.yellow} হলুদ, ${meta.cookieCounts.red} লাল। তৃতীয় পক্ষের ডোমেইন: ${meta.thirdPartyCount}টি (${meta.knownTrackerCount}টি পরিচিত ট্র্যাকার${meta.trackerCompanies.length ? `: ${meta.trackerCompanies.join(', ')}` : ''})।`
      : `Cookies: ${meta.cookieCounts.green} green, ${meta.cookieCounts.yellow} yellow, ${meta.cookieCounts.red} red${cb.available ? ` (${cb.thirdParty} third-party, ${cb.missingSecure} missing Secure)` : ''}. Third-party domains: ${meta.thirdPartyCount} (${meta.knownTrackerCount} known trackers${meta.trackerCompanies.length ? `: ${meta.trackerCompanies.join(', ')}` : ''}).`,
  };

  const connectionAndBehaviour = {
    protocol: meta.isHttp ? 'HTTP' : 'HTTPS',
    insecureForms: meta.insecureForms,
    mixedContentNote: bn ? 'আলাদাভাবে পরীক্ষিত নয়' : 'Not tested separately',
    hiddenIframes: meta.hiddenIframes,
    popupAttempts: meta.popupAttempts,
    redirectHops: meta.redirectHopCount,
    fingerprintingSignals: meta.fingerprintingSignals,
    clipboardEvents: meta.clipboardEvents,
    storageSummary: meta.storage,
    summary: bn
      ? `প্রোটোকল: ${meta.isHttp ? 'HTTP (অনিরাপদ)' : 'HTTPS'}, অনিরাপদ ফর্ম: ${meta.insecureForms}, লুকানো আইফ্রেম: ${meta.hiddenIframes}, পপ-আপ: ${meta.popupAttempts}, রিডাইরেক্ট ধাপ: ${meta.redirectHopCount}, ফিঙ্গারপ্রিন্টিং: ${meta.fingerprintingSignals.join(', ') || 'নেই'}।`
      : `Protocol: ${meta.isHttp ? 'HTTP' : 'HTTPS'}, Insecure forms: ${meta.insecureForms}, Hidden iframes: ${meta.hiddenIframes}, Pop-ups: ${meta.popupAttempts}, Redirect hops: ${meta.redirectHopCount}, Fingerprinting: ${meta.fingerprintingSignals.join(', ') || 'none'}.`,
  };

  const permissions = {
    runtimeRequested: meta.permissionsRequested,
    contentSettings: meta.contentSettings,
    grantedList: grantedPerms,
    summary: bn
      ? `অনুমোদিত (contentSettings): ${grantedPerms.join(', ') || 'কোনো ঝুঁকিপূর্ণ অনুমতি চালু নেই'} | পাতাটি অনুরোধ/যাচাই করেছে: ${meta.permissionsRequested.join(', ') || 'নেই'}।`
      : `Allowed (contentSettings): ${grantedPerms.join(', ') || 'no non-default allow rules observed'} | Requested/checked by page: ${meta.permissionsRequested.join(', ') || 'none'}.`,
  };

  const finalAssessment =
    classification === 'safe'
      ? bn
        ? `${meta.website} (${score}/100 — নিরাপদ) বর্তমান পর্যবেক্ষণে কম ঝুঁকিপূর্ণ; স্বাভাবিক ব্রাউজিংয়ের উপযোগী।`
        : `${meta.website} (${score}/100 — Safe) appears low-risk based on observed signals and is suitable for normal browsing.`
      : classification === 'caution'
      ? bn
        ? `${meta.website} (${score}/100 — সতর্কতা) ব্যবহার করা যাবে তবে ট্র্যাকিং ও অনুমতি বিষয়ে সচেতন থাকা উচিত; সংবেদনশীল তথ্য দেওয়ার আগে সংযোগ ও কুকি যাচাই করুন।`
        : `${meta.website} (${score}/100 — Caution) is usable with awareness: consider cleaning tracking cookies and avoiding unnecessary permissions.`
      : bn
      ? `${meta.website} (${score}/100 — ঝুঁকিপূর্ণ) উচ্চ ঝুঁকি বা ব্যাপক ট্র্যাকিং দেখাচ্ছে; বিশেষ করে লগইন বা আর্থিক তথ্য দেওয়া থেকে সতর্ক থাকুন।`
      : `${meta.website} (${score}/100 — Risky) exhibits significant risk or heavy tracking; browse cautiously and avoid entering sensitive credentials unless verified.`;

  return {
    websiteInfo: {
      website: meta.website,
      url: meta.url,
      scannedAt: meta.scannedAt,
      mode,
      language: lang,
      isWhitelisted: meta.isWhitelisted,
    },
    website: meta.website,
    url: meta.url,
    score,
    classification,
    summary: finalAssessment,
    scoreExplanation: {
      scoreMeaning,
      whyAssigned,
      contributions,
      biggestInfluences: contributions.slice(0, 3),
      positiveFactors: positives,
      scoreSensitivity,
    },
    assessments,
    highestSeverity: highestSeverity(findings, 'informational'),
    findings,
    concerns: findings, // backward-compatible alias
    whyItMatters: findings.map((f) => f.consequence).slice(0, 2).join(' '),
    sections: {
      cookieAndTracker,
      connectionAndBehaviour,
      permissions,
      positives,
      majorConcerns,
      unavailableSignals,
    },
    recommendations: [...recommendations].slice(0, 5),
    finalAssessment,
    analyzedAt: Date.now(),
    status: 'fallback',
    sourceLabel: bn ? 'স্থানীয় নিয়ম-ভিত্তিক বিশ্লেষণ (অফলাইন)' : 'Local rule-based analysis (verified evidence)',
    mode,
    language: lang,
  };
}

/**
 * Request an AI-powered risk explanation for an existing SiteReport.
 * Uses external backend ONLY when HTTPS backend URL is valid and explicit consent is granted.
 * Always preserves exact verified score breakdown and falls back safely if AI is unavailable.
 * @param {import('./storage.js').SiteReport} report
 * @param {Object} [options]
 * @param {typeof fetch} [options.fetchFn]
 * @param {Object} [options.settingsOverride]
 * @param {Object|null} [options.permissionsAudit]
 * @param {Array<Object>} [options.siteDownloads]
 * @returns {Promise<Object>}
 */
export async function analyzeWebsiteRisk(report, options = {}) {
  const settings = options.settingsOverride || (await getSettings());
  const lang = settings.language === 'bn' ? 'bn' : 'en';
  const mode = settings.mode === 'expert' ? 'expert' : 'simple';
  const fetchFn = options.fetchFn || fetch;

  const sanitized = sanitizeReportForAi(report, {
    permissionsAudit: options.permissionsAudit || null,
    siteDownloads: options.siteDownloads || [],
  });
  const fallback = buildRuleBasedExplanation(sanitized, lang, mode);

  const backendBase = validateBackendUrl(settings.aiBackendUrl);
  if (!backendBase || !settings.aiConsent) {
    return {
      ...fallback,
      status: 'fallback',
      fallbackReason: !backendBase ? 'not_configured' : 'consent_not_granted',
    };
  }

  const endpoint = backendBase.endsWith('/api/ai-explain')
    ? backendBase
    : `${backendBase}/api/ai-explain`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), AI_TIMEOUT_MS);

  try {
    const res = await fetchFn(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        metadata: sanitized,
        language: lang,
        mode,
      }),
      signal: controller.signal,
    });

    if (res.status === 429) {
      return { ...fallback, status: 'fallback', fallbackReason: 'rate_limited' };
    }
    if (!res.ok) {
      return { ...fallback, status: 'fallback', fallbackReason: `http_${res.status}` };
    }

    const data = await res.json();
    const rawFindings = Array.isArray(data?.findings)
      ? data.findings
      : Array.isArray(data?.concerns)
      ? data.concerns
      : null;

    if (
      !data ||
      typeof data.summary !== 'string' ||
      !data.summary.trim() ||
      !Array.isArray(rawFindings) ||
      !Array.isArray(data.recommendations)
    ) {
      return { ...fallback, status: 'fallback', fallbackReason: 'invalid_response' };
    }

    const validatedFindings = rawFindings.slice(0, 6).map((c) => {
      const sev = String(c?.severity || 'medium').toLowerCase();
      return {
        severity: SEVERITY_LEVELS.has(sev) ? sev : 'medium',
        title: String(c?.title || ''),
        evidence: String(c?.evidence || ''),
        whyItMatters: String(c?.whyItMatters || ''),
        explanation: String(c?.explanation || c?.whyItMatters || ''),
        consequence: String(c?.consequence || ''),
        recommendation: String(c?.recommendation || ''),
      };
    });

    return {
      ...fallback,
      summary: data.summary.trim(),
      scoreExplanation: {
        ...fallback.scoreExplanation,
        whyAssigned: typeof data.whyAssigned === 'string' && data.whyAssigned.trim()
          ? data.whyAssigned.trim()
          : fallback.scoreExplanation.whyAssigned,
        scoreSensitivity: typeof data.scoreSensitivity === 'string' && data.scoreSensitivity.trim()
          ? data.scoreSensitivity.trim()
          : fallback.scoreExplanation.scoreSensitivity,
      },
      findings: validatedFindings,
      concerns: validatedFindings,
      whyItMatters: String(data.whyItMatters || fallback.whyItMatters),
      recommendations: data.recommendations.slice(0, 5).map(String),
      finalAssessment: typeof data.finalAssessment === 'string' && data.finalAssessment.trim()
        ? data.finalAssessment.trim()
        : data.summary.trim(),
      analyzedAt: Date.now(),
      status: 'ai',
      fallbackReason: undefined,
      sourceLabel: lang === 'bn'
        ? 'বাহ্যিক AI ব্যাখ্যা (স্যানিটাইজড মেটাডেটা + যাচাইকৃত স্কোর)'
        : 'External AI explanation (sanitized metadata + verified score)',
    };
  } catch (err) {
    const reason = err?.name === 'AbortError' ? 'timeout' : 'network_error';
    return { ...fallback, status: 'fallback', fallbackReason: reason };
  } finally {
    clearTimeout(timer);
  }
}
