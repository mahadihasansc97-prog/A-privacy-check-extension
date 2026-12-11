/**
 * @fileoverview Offline phishing and unsafe site checker for PrivacyGuard.
 * Checks hostnames against bundled bad-domains.json (stored as a Set) and
 * applies local URL/domain heuristics including Levenshtein look-alike detection.
 */

import { hasPhishBypass, localGet, maskUrl } from './storage.js';

const TOP_BRANDS = [
  'paypal', 'google', 'facebook', 'instagram', 'microsoft', 'apple', 'amazon',
  'netflix', 'whatsapp', 'youtube', 'github', 'linkedin',
  'bkash', 'nagad', 'rocket', 'dutchbanglabank', 'brac', 'sonalibank',
  'islamicbank', 'citybank', 'upay', 'pathao', 'daraz',
];

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'tk', 'ml', 'ga', 'cf',
  'work', 'buzz', 'rest', 'cam', 'icu', 'support', 'info', 'pw',
]);

const LOGIN_KEYWORDS = /(login|signin|sign-in|verify|verification|account|update|secure|banking|wallet|password|otp|pin)/i;

let badDomainsSet = null;

/**
 * Load bundled bad-domains.json into an in-memory Set.
 * @returns {Promise<Set<string>>}
 */
export async function getBadDomainsSet() {
  if (badDomainsSet) return badDomainsSet;
  let list = [];
  try {
    if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
      const res = await fetch(chrome.runtime.getURL('data/bad-domains.json'));
      if (res.ok) list = await res.json();
    } else {
      const fs = await import('node:fs');
      const path = await import('node:path');
      const url = await import('node:url');
      const dir = path.dirname(url.fileURLToPath(import.meta.url));
      list = JSON.parse(fs.readFileSync(path.resolve(dir, '../../data/bad-domains.json'), 'utf8'));
    }
  } catch (err) {
    console.warn('PrivacyGuard failed to load bad-domains.json:', err);
  }
  const set = new Set(Array.isArray(list) ? list.map((d) => String(d).toLowerCase()) : []);
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const extra = await localGet('pg_refreshed_bad_domains');
      if (Array.isArray(extra.pg_refreshed_bad_domains)) {
        for (const d of extra.pg_refreshed_bad_domains) {
          set.add(String(d).toLowerCase());
        }
      }
    }
  } catch {
    // Ignore in unit test mode
  }
  badDomainsSet = set;
  return badDomainsSet;
}

/**
 * Invalidate cached bad-domains Set after an optional list refresh.
 */
export function invalidateBadDomainsCache() {
  badDomainsSet = null;
}

/**
 * Compute Levenshtein edit distance between two short strings.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  const curr = new Array(b.length + 1);
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

/**
 * Check if a hostname is a look-alike (typosquat, Levenshtein <= 1) of a top brand.
 * @param {string} hostname
 * @returns {string|null} Matched brand name if suspicious look-alike, else null
 */
export function detectLookalikeBrand(hostname) {
  if (!hostname) return null;
  const lower = hostname.toLowerCase();
  const labels = lower.split('.').filter(Boolean);
  if (labels.length < 2) return null;

  // Ignore exact official brand domain (e.g. paypal.com, bkash.com, google.com)
  const sld = labels.length >= 3 && labels[labels.length - 2].length <= 3
    ? labels[labels.length - 3]
    : labels[labels.length - 2];

  // Check primary label and any subdomain labels
  for (const label of labels.slice(0, -1)) {
    const normalized = label
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/5/g, 's');

    for (const brand of TOP_BRANDS) {
      if (label === brand) {
        // Brand appears in subdomain while actual SLD is different (e.g., bkash.evil.xyz)
        if (label !== sld) return brand;
        continue;
      }
      if (Math.abs(label.length - brand.length) <= 1 && label.length >= 4) {
        const distRaw = levenshtein(label, brand);
        const distNorm = levenshtein(normalized, brand);
        if ((distRaw > 0 && distRaw <= 1) || (distNorm <= 1 && label !== brand)) {
          return brand;
        }
      }
    }
  }
  return null;
}

/**
 * Check whether a hostname matches the offline bad-domains Set (checking subdomains up to eTLD+1).
 * @param {string} hostname
 * @param {Set<string>} set
 * @returns {boolean}
 */
export function isHostnameInBadSet(hostname, set) {
  if (!hostname || !set || set.size === 0) return false;
  const parts = hostname.toLowerCase().split('.');
  for (let i = 0; i <= parts.length - 2; i++) {
    if (set.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

/**
 * Assess a URL against offline bad-domains list and phishing heuristics.
 * @param {string} rawUrl
 * @returns {Promise<{isBadDomain: boolean, lookalikeOf: string|null, heuristicFlags: Array<string>, shouldWarn: boolean}>}
 */
export async function assessUrlSafety(rawUrl) {
  const result = {
    isBadDomain: false,
    lookalikeOf: null,
    heuristicFlags: [],
    shouldWarn: false,
  };
  if (!rawUrl || (!rawUrl.startsWith('http://') && !rawUrl.startsWith('https://'))) {
    return result;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return result;
  }

  const host = parsed.hostname.toLowerCase();
  const badSet = await getBadDomainsSet();
  if (isHostnameInBadSet(host, badSet)) {
    result.isBadDomain = true;
    result.shouldWarn = true;
  }

  // IP address hostname (skip private/loopback dev hosts)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const isLocalIp =
      host === '127.0.0.1' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host);
    if (!isLocalIp) {
      result.heuristicFlags.push('ip_hostname');
    }
  }

  // Punycode IDN homograph indicator
  if (host.includes('xn--')) {
    result.heuristicFlags.push('punycode');
  }

  // More than 4 subdomain levels (i.e. > 5 labels total)
  const labels = host.split('.').filter(Boolean);
  if (labels.length > 5) {
    result.heuristicFlags.push('excessive_subdomains');
  }

  // Look-alike domain check
  const lookalike = detectLookalikeBrand(host);
  if (lookalike) {
    result.lookalikeOf = lookalike;
    result.shouldWarn = true;
  }

  // '@' in URL (userinfo trick)
  if (parsed.username || parsed.password || rawUrl.includes('@')) {
    result.heuristicFlags.push('at_in_url');
    result.shouldWarn = true;
  }

  // Suspicious TLD combined with login keywords
  const tld = labels[labels.length - 1] || '';
  if (SUSPICIOUS_TLDS.has(tld) && LOGIN_KEYWORDS.test(`${host}${parsed.pathname}`)) {
    result.heuristicFlags.push('suspicious_tld_login');
    result.shouldWarn = true;
  }

  return result;
}

/**
 * Redirect a tab to the full-page site warning UI if unsafe and not bypassed.
 * @param {number} tabId
 * @param {string} rawUrl
 * @param {Object} safety
 * @returns {Promise<boolean>} true if warning page was opened
 */
export async function maybeTriggerSiteWarning(tabId, rawUrl, safety) {
  if (!safety || !safety.shouldWarn) return false;
  let host = '';
  try {
    host = new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return false;
  }
  if (await hasPhishBypass(host)) return false;

  const params = new URLSearchParams({
    target: maskUrl(rawUrl),
    fullUrl: rawUrl,
    host,
    badDomain: safety.isBadDomain ? '1' : '0',
    lookalike: safety.lookalikeOf || '',
    flags: safety.heuristicFlags.join(','),
  });
  const warningUrl = chrome.runtime.getURL(`src/ui/warning/site-warning.html?${params.toString()}`);
  try {
    await chrome.tabs.update(tabId, { url: warningUrl });
    return true;
  } catch (err) {
    console.warn('PrivacyGuard maybeTriggerSiteWarning failed:', err);
    return false;
  }
}
