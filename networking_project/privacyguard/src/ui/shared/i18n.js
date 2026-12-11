/**
 * @fileoverview Runtime bilingual i18n helper (en / bn) and theme applier.
 * Reads directly from _locales/<lang>/messages.json so in-app language switching
 * works immediately regardless of browser UI language.
 */

const localeCache = {};
let activeLang = 'en';

/**
 * Load locale messages JSON for the specified language ('en' or 'bn').
 * @param {"en"|"bn"} lang
 * @returns {Promise<Object>}
 */
export async function loadLocale(lang) {
  const target = lang === 'bn' ? 'bn' : 'en';
  activeLang = target;
  if (localeCache[target]) return localeCache[target];

  try {
    const url = chrome.runtime.getURL(`_locales/${target}/messages.json`);
    const res = await fetch(url);
    if (res.ok) {
      localeCache[target] = await res.json();
      return localeCache[target];
    }
  } catch (err) {
    console.warn('PrivacyGuard loadLocale failed:', err);
  }
  return {};
}

/**
 * Get the currently active UI language code.
 * @returns {"en"|"bn"}
 */
export function getActiveLang() {
  return activeLang;
}

/**
 * Translate a message key using the selected locale JSON with $1, $2 substitutions.
 * @param {string} key
 * @param {Array<string|number>} [params=[]]
 * @returns {string}
 */
export function t(key, params = []) {
  const dict = localeCache[activeLang] || localeCache.en || {};
  let msg = dict[key]?.message;
  if (!msg && chrome?.i18n?.getMessage) {
    msg = chrome.i18n.getMessage(key);
  }
  if (!msg) return key;

  const list = Array.isArray(params) ? params : [params];
  list.forEach((val, idx) => {
    msg = msg.replace(new RegExp(`\\$${idx + 1}`, 'g'), String(val));
  });
  return msg;
}

/**
 * Apply theme ('system' | 'light' | 'dark') to the document root.
 * @param {"system"|"light"|"dark"} theme
 */
export function applyTheme(theme) {
  const root = document.documentElement;
  if (theme === 'dark' || theme === 'light') {
    root.setAttribute('data-theme', theme);
  } else {
    root.removeAttribute('data-theme');
  }
}

/**
 * Translate all elements in the current document that carry data-i18n attributes.
 */
export function translateDocument() {
  document.documentElement.lang = activeLang;
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    const key = node.getAttribute('data-i18n');
    if (key) node.textContent = t(key);
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
    const key = node.getAttribute('data-i18n-placeholder');
    if (key) node.setAttribute('placeholder', t(key));
  });
  document.querySelectorAll('[data-i18n-aria]').forEach((node) => {
    const key = node.getAttribute('data-i18n-aria');
    if (key) node.setAttribute('aria-label', t(key));
  });
}
