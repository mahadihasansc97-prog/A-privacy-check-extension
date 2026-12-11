/**
 * @fileoverview Safe DOM utilities, messaging wrapper, and formatting helpers.
 * All page-derived strings are rendered strictly via textContent.
 */

import { getActiveLang } from './i18n.js';

/**
 * Send a typed message to the background service worker.
 * @param {Object} message
 * @returns {Promise<any>}
 */
export function sendMessage(message) {
  return new Promise((resolve, reject) => {
    try {
      chrome.runtime.sendMessage(message, (response) => {
        const err = chrome.runtime.lastError;
        if (err) {
          reject(new Error(err.message));
          return;
        }
        resolve(response || { ok: false });
      });
    } catch (err) {
      reject(err);
    }
  });
}

/**
 * Create a DOM element safely using textContent (never innerHTML for data).
 * @param {string} tag
 * @param {Object} [attrs={}]
 * @param {string|Node|Array<string|Node>} [children=[]]
 * @returns {HTMLElement}
 */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === 'className') {
      node.className = v;
    } else if (k === 'textContent') {
      node.textContent = String(v);
    } else if (k.startsWith('on') && typeof v === 'function') {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

/**
 * Format cookie lifetime into human-friendly text in en or bn.
 * @param {boolean} isSession
 * @param {number|undefined} expirationDate
 * @returns {string}
 */
export function formatCookieLifetime(isSession, expirationDate) {
  const bn = getActiveLang() === 'bn';
  if (isSession || !expirationDate) {
    return bn ? 'সেশন (ব্রাউজার বন্ধে মুছবে)' : 'Session';
  }
  const days = Math.max(0, Math.round((expirationDate - Date.now() / 1000) / 86400));
  if (days < 1) return bn ? '১ দিনের কম' : '< 1 day';
  if (days < 30) return bn ? `${days} দিন` : `${days}d`;
  const months = Math.round(days / 30);
  if (months < 12) return bn ? `${months} মাস` : `${months}mo`;
  const years = (days / 365).toFixed(1);
  return bn ? `${years} বছর` : `${years}y`;
}

/**
 * Format a timestamp into short readable local date/time.
 * @param {number} ts
 * @returns {string}
 */
export function formatDateTime(ts) {
  if (!ts) return '';
  try {
    return new Date(ts).toLocaleString(getActiveLang() === 'bn' ? 'bn-BD' : 'en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return new Date(ts).toISOString();
  }
}

/**
 * Trigger a client-side file download (for CSV / JSON exports).
 * @param {string} filename
 * @param {string} content
 * @param {string} mimeType
 */
export function triggerLocalDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
