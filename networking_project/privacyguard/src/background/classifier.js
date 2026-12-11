/**
 * @fileoverview Cookie and tracker domain classification engine for PrivacyGuard.
 * Implements registrable domain extraction (with public-suffix support including .bd),
 * offline tracker/cookie database matching, and heuristic cookie classification.
 */

import { getCookieOverrides, localGet } from './storage.js';

const MULTI_PART_SUFFIXES = new Set([
  'com.bd', 'gov.bd', 'edu.bd', 'org.bd', 'net.bd', 'ac.bd', 'mil.bd',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'net.uk', 'me.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'com.cn', 'co.kr', 'com.sg', 'com.my', 'com.pk', 'co.za', 'co.nz', 'com.tr', 'com.mx',
]);

const ESSENTIAL_REGEX = /(?:^|[_-])(session|sess|sid|csrf|xsrf|auth|token|login|cart)(?:$|[_-])|^__(host|secure)-/i;
const SESSION_LIKE_REGEX = /(session|sess|sid|auth|token|login|jwt)/i;
const PREFERENCE_REGEX = /(?:^|[_-])(lang|locale|theme|consent|currency|tz|timezone)(?:$|[_-])/i;

let trackersCache = null;
let cookieDbCache = null;
let cookieExactMap = null;
let cookiePrefixList = null;

/**
 * Load bundled data JSON via chrome.runtime.getURL (works in MV3 service worker and tests).
 * @param {string} relativePath
 * @returns {Promise<any>}
 */
async function loadBundledJson(relativePath) {
  if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
    const res = await fetch(chrome.runtime.getURL(relativePath));
    if (!res.ok) throw new Error(`Failed to load ${relativePath}: ${res.status}`);
    return res.json();
  }
  // Fallback for Node unit tests
  const fs = await import('node:fs');
  const path = await import('node:path');
  const url = await import('node:url');
  const dir = path.dirname(url.fileURLToPath(import.meta.url));
  const fullPath = path.resolve(dir, '../../', relativePath);
  return JSON.parse(fs.readFileSync(fullPath, 'utf8'));
}

/**
 * Load and cache trackers.json (plus optional user-refreshed tracker overrides).
 * @returns {Promise<Object<string, {company: string, category: string}>>}
 */
export async function getTrackersMap() {
  if (trackersCache) return trackersCache;
  const base = await loadBundledJson('data/trackers.json');
  let merged = base;
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const stored = await localGet('pg_refreshed_trackers');
      if (stored.pg_refreshed_trackers && typeof stored.pg_refreshed_trackers === 'object') {
        merged = { ...base, ...stored.pg_refreshed_trackers };
      }
    }
  } catch {
    // Ignore storage fallback error in unit tests
  }
  trackersCache = merged;
  return trackersCache;
}

/**
 * Load and index cookie-db.json for fast O(1) exact and wildcard prefix matching.
 * @returns {Promise<{exact: Map<string, Object>, prefixes: Array<Object>}>}
 */
export async function getCookieDbIndex() {
  if (cookieExactMap && cookiePrefixList) {
    return { exact: cookieExactMap, prefixes: cookiePrefixList };
  }
  cookieDbCache = await loadBundledJson('data/cookie-db.json');
  cookieExactMap = new Map();
  cookiePrefixList = [];

  for (const entry of cookieDbCache) {
    const pat = String(entry.pattern || '').trim();
    if (!pat) continue;
    const lower = pat.toLowerCase();
    if (entry.wildcard || pat.includes('*')) {
      const prefix = lower.replace(/\*.*$/, '');
      if (prefix.length >= 2) {
        cookiePrefixList.push({ ...entry, prefix });
      }
    } else if (!cookieExactMap.has(lower)) {
      cookieExactMap.set(lower, entry);
    }
  }
  // Sort longest prefix first for most-specific match
  cookiePrefixList.sort((a, b) => b.prefix.length - a.prefix.length);
  return { exact: cookieExactMap, prefixes: cookiePrefixList };
}

/**
 * Clear in-memory caches (e.g. after optional list refresh).
 */
export function invalidateClassifierCache() {
  trackersCache = null;
  cookieDbCache = null;
  cookieExactMap = null;
  cookiePrefixList = null;
}

/**
 * Extract the registrable domain (eTLD+1) from a hostname or cookie domain.
 * Handles common multi-part suffixes such as .com.bd, .gov.bd, .co.uk, .com.au.
 * @param {string} hostname
 * @returns {string}
 */
export function getRegistrableDomain(hostname) {
  if (!hostname || typeof hostname !== 'string') return '';
  const clean = hostname.trim().toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
  if (!clean) return '';
  if (clean === 'localhost' || /^[0-9.]+$/.test(clean) || clean.includes(':')) {
    return clean;
  }
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/**
 * Look up a domain (walking parent subdomains) in trackers.json.
 * @param {string} hostname
 * @param {Object<string, {company: string, category: string}>} trackers
 * @returns {{domain: string, company: string, category: string}|null}
 */
export function lookupTrackerDomain(hostname, trackers) {
  if (!hostname || !trackers) return null;
  const clean = hostname.toLowerCase().replace(/^\.+/, '');
  const parts = clean.split('.');
  for (let i = 0; i <= parts.length - 2; i++) {
    const candidate = parts.slice(i).join('.');
    if (trackers[candidate]) {
      return { domain: candidate, ...trackers[candidate] };
    }
  }
  return null;
}

/**
 * Match a cookie name against the Open Cookie Database index.
 * @param {string} cookieName
 * @param {{exact: Map<string, Object>, prefixes: Array<Object>}} index
 * @returns {Object|null}
 */
export function lookupCookiePattern(cookieName, index) {
  if (!cookieName || !index) return null;
  const lower = cookieName.toLowerCase();
  if (index.exact.has(lower)) {
    return index.exact.get(lower);
  }
  for (const item of index.prefixes) {
    if (lower.startsWith(item.prefix)) {
      return item;
    }
  }
  return null;
}

/**
 * Check whether a cookie name looks like an essential authentication/session cookie.
 * @param {string} name
 * @returns {boolean}
 */
export function isEssentialCookieName(name) {
  return ESSENTIAL_REGEX.test(name || '');
}

/**
 * Classify a single Chrome cookie for a given site hostname.
 * @param {chrome.cookies.Cookie} cookie
 * @param {string} siteHostname
 * @param {Object} [options]
 * @param {boolean} [options.isWhitelisted=false]
 * @param {Object<string, string>} [options.overrides={}]
 * @param {Object} [options.trackers]
 * @param {Object} [options.cookieIndex]
 * @returns {Promise<import('./storage.js').CookieRecord>}
 */
export async function classifyCookie(cookie, siteHostname, options = {}) {
  const trackers = options.trackers || (await getTrackersMap());
  const cookieIndex = options.cookieIndex || (await getCookieDbIndex());
  const overrides = options.overrides || (await getCookieOverrides().catch(() => ({})));

  const siteReg = getRegistrableDomain(siteHostname);
  const cookieDomainClean = String(cookie.domain || '').replace(/^\.+/, '').toLowerCase();
  const cookieReg = getRegistrableDomain(cookieDomainClean);
  const isThirdParty = Boolean(siteReg && cookieReg && siteReg !== cookieReg);

  const nowSec = Date.now() / 1000;
  const lifetimeDays =
    !cookie.session && typeof cookie.expirationDate === 'number'
      ? Math.max(0, (cookie.expirationDate - nowSec) / 86400)
      : 0;

  const essentialName = isEssentialCookieName(cookie.name);
  const trackerHit = lookupTrackerDomain(cookieDomainClean, trackers);
  const dbHit = lookupCookiePattern(cookie.name, cookieIndex);

  let category = 'green';
  let purpose = 'unknown';
  let company = trackerHit?.company || dbHit?.company || null;
  const reasons = [];

  // 1. Whitelisted site keeps normal category but sets protected: true
  const isProtected = Boolean(options.isWhitelisted || (!isThirdParty && essentialName));

  // User local override ("Report as wrong")
  if (overrides && overrides[cookie.name]) {
    category = overrides[cookie.name];
    purpose = category === 'green' ? 'essential' : category === 'red' ? 'advertising' : 'analytics';
    reasons.push({ key: 'reason_user_override' });
  } else if (!isThirdParty && essentialName) {
    // Safety guard: never flag essential first-party auth cookies as red (step 4 precedence for safety)
    category = 'green';
    purpose = 'essential';
    reasons.push({ key: 'reason_essential_first_party' });
  } else if (
    trackerHit &&
    (trackerHit.category === 'advertising' ||
      trackerHit.category === 'fingerprinting' ||
      trackerHit.category === 'cryptomining' ||
      trackerHit.category === 'social' ||
      isThirdParty)
  ) {
    // 2. Domain in trackers.json
    category = 'red';
    purpose = trackerHit.category === 'analytics' ? 'analytics' : 'advertising';
    company = trackerHit.company;
    reasons.push(
      company
        ? { key: 'reason_known_tracker', params: [company] }
        : { key: 'reason_known_tracker_generic' }
    );
  } else if (dbHit) {
    // 3. Name matches cookie-db.json
    category = dbHit.category;
    purpose = dbHit.purpose || 'unknown';
    company = company || dbHit.company || null;
    const reasonKey =
      category === 'red'
        ? 'reason_cookie_db_red'
        : category === 'yellow'
        ? 'reason_cookie_db_yellow'
        : 'reason_cookie_db_green';
    reasons.push({ key: reasonKey, params: [company || dbHit.pattern] });
  } else if (isThirdParty && (cookie.sameSite === 'no_restriction' || cookie.sameSite === 'none')) {
    // 5. Third-party + SameSite=None
    category = 'red';
    purpose = 'advertising';
    reasons.push({ key: 'reason_third_party_cross_site' });
  } else if (!isThirdParty && lifetimeDays > 365 && !essentialName) {
    // 6. First-party + lifetime > 365 days + not essential
    category = 'yellow';
    purpose = PREFERENCE_REGEX.test(cookie.name) ? 'preference' : 'unknown';
    reasons.push({ key: 'reason_long_lifetime' });
  } else if (!isThirdParty && PREFERENCE_REGEX.test(cookie.name)) {
    // 7. Preference patterns first-party
    category = 'yellow';
    purpose = 'preference';
    reasons.push({ key: 'reason_preference' });
  } else if (!isThirdParty && (cookie.session || lifetimeDays < 30)) {
    // 8. First-party session or lifetime < 30 days
    category = 'green';
    purpose = 'essential';
    reasons.push({ key: 'reason_first_party_short' });
  } else if (isThirdParty) {
    // 9a. Anything else third-party
    category = 'yellow';
    purpose = 'unknown';
    reasons.push({ key: 'reason_unknown_third_party' });
  } else {
    // 9b. Anything else first-party
    category = 'green';
    purpose = 'unknown';
    reasons.push({ key: 'reason_first_party_other' });
  }

  // Extra attribute-based reasons
  if (!cookie.secure) {
    reasons.push({ key: 'reason_missing_secure' });
  }
  if (!cookie.httpOnly && SESSION_LIKE_REGEX.test(cookie.name)) {
    reasons.push({ key: 'reason_missing_httponly_on_session_like' });
  }
  if (!cookie.session && lifetimeDays > 730) {
    reasons.push({ key: 'reason_very_long_lifetime' });
  }

  return {
    name: cookie.name,
    domain: cookie.domain,
    path: cookie.path || '/',
    secure: Boolean(cookie.secure),
    httpOnly: Boolean(cookie.httpOnly),
    sameSite: cookie.sameSite || 'unspecified',
    session: Boolean(cookie.session),
    expirationDate: cookie.expirationDate,
    isThirdParty,
    category,
    purpose,
    company,
    reasons,
    storeId: cookie.storeId || '0',
    partitionKey: cookie.partitionKey,
    protected: isProtected,
  };
}
