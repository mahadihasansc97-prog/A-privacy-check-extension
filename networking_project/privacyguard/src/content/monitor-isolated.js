/**
 * @fileoverview Isolated-world content script for PrivacyGuard.
 * Observes hidden iframes, invisible click overlays, insecure/cross-domain forms,
 * clipboard hijacking, storage counts, trusted user gestures, and optional
 * post-load cookie banner rejection.
 */
(() => {
  if (window.__pgIsolatedInstalled) return;
  window.__pgIsolatedInstalled = true;

  const MAIN_SOURCE = '__pg_main__';
  const WALLET_REGEX = /\b(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[A-Za-z1-9]{33})\b/;

  const seenHiddenIframes = new WeakSet();
  const seenOverlays = new WeakSet();
  const seenInsecureForms = new WeakSet();

  const queue = {
    hiddenIframes: 0,
    popupAttempts: 0,
    clipboardEvents: 0,
    insecureForms: 0,
    permissionsRequested: new Set(),
    fingerprinting: { canvas: 0, webgl: 0, audio: 0, fonts: 0, webrtc: 0, screen: 0 },
    storage: null,
  };

  let flushTimer = null;
  let lastGestureSent = 0;

  function safeSendMessage(msg, cb) {
    try {
      if (!chrome?.runtime?.id) return;
      chrome.runtime.sendMessage(msg, (res) => {
        void chrome.runtime.lastError;
        if (cb) cb(res);
      });
    } catch {
      // Extension context invalidated on update/reload
    }
  }

  function scheduleFlush() {
    if (flushTimer) return;
    flushTimer = setTimeout(() => {
      flushTimer = null;
      const fp = queue.fingerprinting;
      const hasFp = fp.canvas || fp.webgl || fp.audio || fp.fonts || fp.webrtc || fp.screen;
      const hasAny =
        queue.hiddenIframes ||
        queue.popupAttempts ||
        queue.clipboardEvents ||
        queue.insecureForms ||
        queue.permissionsRequested.size ||
        hasFp ||
        queue.storage;

      if (!hasAny) return;

      safeSendMessage({
        type: 'PG_CONTENT_SIGNAL',
        payload: {
          hiddenIframes: queue.hiddenIframes,
          popupAttempts: queue.popupAttempts,
          clipboardEvents: queue.clipboardEvents,
          insecureForms: queue.insecureForms,
          permissionsRequested: [...queue.permissionsRequested],
          fingerprinting: { ...fp },
          storage: queue.storage,
        },
      });

      queue.hiddenIframes = 0;
      queue.popupAttempts = 0;
      queue.clipboardEvents = 0;
      queue.insecureForms = 0;
      queue.permissionsRequested.clear();
      fp.canvas = 0;
      fp.webgl = 0;
      fp.audio = 0;
      fp.fonts = 0;
      fp.webrtc = 0;
      fp.screen = 0;
      queue.storage = null;
    }, 500);
  }

  // Receive rate-limited signals from MAIN world
  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.source !== MAIN_SOURCE || data.type !== 'signals' || !data.payload) return;
    const p = data.payload;
    if (p.fingerprinting) {
      for (const k of ['canvas', 'webgl', 'audio', 'fonts', 'webrtc', 'screen']) {
        if (typeof p.fingerprinting[k] === 'number') {
          queue.fingerprinting[k] += p.fingerprinting[k];
        }
      }
    }
    if (Array.isArray(p.permissionsRequested)) {
      for (const perm of p.permissionsRequested) queue.permissionsRequested.add(perm);
    }
    if (typeof p.popupAttempts === 'number') queue.popupAttempts += p.popupAttempts;
    if (typeof p.clipboardEvents === 'number') queue.clipboardEvents += p.clipboardEvents;
    scheduleFlush();
  });

  // Track trusted user gestures for download protection & popup attribution
  const onTrustedGesture = (ev) => {
    if (!ev.isTrusted) return;
    const now = Date.now();
    if (now - lastGestureSent > 800) {
      lastGestureSent = now;
      safeSendMessage({ type: 'PG_USER_GESTURE' });
    }
  };
  window.addEventListener('pointerdown', onTrustedGesture, { capture: true, passive: true });
  window.addEventListener('keydown', onTrustedGesture, { capture: true, passive: true });
  window.addEventListener('click', onTrustedGesture, { capture: true, passive: true });

  // Detect clipboard hijacking on copy event
  document.addEventListener(
    'copy',
    (ev) => {
      try {
        const selectedText = String(window.getSelection?.()?.toString() || '').trim();
        setTimeout(() => {
          try {
            const clipData = ev.clipboardData?.getData?.('text/plain');
            if (typeof clipData === 'string' && clipData.length > 0 && selectedText && clipData.trim() !== selectedText) {
              if (WALLET_REGEX.test(clipData) || clipData.length > 8) {
                queue.clipboardEvents += 1;
                scheduleFlush();
              }
            }
          } catch {
            // Clipboard read may be restricted
          }
        }, 0);
      } catch {
        // Ignore
      }
    },
    false
  );

  // Also detect synchronous clipboardData.setData override inside page copy handlers
  const origSetData = DataTransfer?.prototype?.setData;
  if (typeof origSetData === 'function') {
    // Note: isolated world DataTransfer prototype is separate from MAIN world; MAIN world handles writeText
  }

  function getSimpleRegistrable(host) {
    const clean = String(host || '').toLowerCase();
    const parts = clean.split('.');
    if (parts.length <= 2) return clean;
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (['com.bd', 'gov.bd', 'edu.bd', 'co.uk', 'com.au'].includes(lastTwo) && parts.length >= 3) {
      return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
  }

  function checkIframe(el) {
    if (!el || el.tagName !== 'IFRAME' || seenHiddenIframes.has(el)) return;
    try {
      const style = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      const isTiny = (rect.width <= 2 && rect.height <= 2) || (el.width === '1' && el.height === '1') || (el.width === '0' && el.height === '0');
      const isHiddenStyle =
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        parseFloat(style.opacity || '1') === 0 ||
        rect.right < -50 ||
        rect.bottom < -50;
      if (isTiny || isHiddenStyle) {
        seenHiddenIframes.add(el);
        queue.hiddenIframes += 1;
        scheduleFlush();
      }
    } catch {
      // Ignore unmounted element
    }
  }

  function checkOverlay(el) {
    if (!el || el.nodeType !== 1 || seenOverlays.has(el)) return;
    if (el.tagName === 'HTML' || el.tagName === 'BODY') return;
    try {
      const style = window.getComputedStyle(el);
      if ((style.position === 'fixed' || style.position === 'absolute') && parseFloat(style.opacity || '1') === 0) {
        const rect = el.getBoundingClientRect();
        const coversScreen = rect.width >= window.innerWidth * 0.8 && rect.height >= window.innerHeight * 0.8;
        const hasHandler = typeof el.onclick === 'function' || el.hasAttribute('onclick') || style.cursor === 'pointer';
        if (coversScreen && hasHandler) {
          seenOverlays.add(el);
          queue.popupAttempts += 1;
          scheduleFlush();
        }
      }
    } catch {
      // Ignore
    }
  }

  function checkForm(form) {
    if (!form || form.tagName !== 'FORM' || seenInsecureForms.has(form)) return;
    try {
      const actionAttr = form.getAttribute('action') || window.location.href;
      const actionUrl = new URL(actionAttr, window.location.href);
      const hasPassword = Boolean(form.querySelector('input[type="password"]'));
      const pageIsHttp = window.location.protocol === 'http:';
      const actionIsHttp = actionUrl.protocol === 'http:';
      const pageReg = getSimpleRegistrable(window.location.hostname);
      const actionReg = getSimpleRegistrable(actionUrl.hostname);
      const crossDomain = Boolean(pageReg && actionReg && pageReg !== actionReg);

      if ((hasPassword && (pageIsHttp || actionIsHttp)) || actionIsHttp || (crossDomain && hasPassword) || crossDomain) {
        seenInsecureForms.add(form);
        queue.insecureForms += 1;
        scheduleFlush();
      }
    } catch {
      // Ignore invalid form action URLs
    }
  }

  function scanSubtree(root) {
    if (!root || root.nodeType !== 1) return;
    if (root.tagName === 'IFRAME') checkIframe(root);
    if (root.tagName === 'FORM') checkForm(root);
    checkOverlay(root);

    const iframes = root.querySelectorAll?.('iframe');
    if (iframes) iframes.forEach(checkIframe);
    const forms = root.querySelectorAll?.('form');
    if (forms) forms.forEach(checkForm);
  }

  // Observe DOM additions efficiently
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType === 1) {
          scanSubtree(node);
        }
      }
    }
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  } else {
    document.addEventListener('DOMContentLoaded', () => {
      if (document.documentElement) {
        observer.observe(document.documentElement, { childList: true, subtree: true });
      }
    });
  }

  // Initial scan + storage report + optional cookie banner helper after page load
  window.addEventListener('DOMContentLoaded', () => {
    if (document.body) scanSubtree(document.body);
    // Also detect standalone password inputs on HTTP pages outside a form
    if (window.location.protocol === 'http:' && document.querySelector('input[type="password"]') && !document.querySelector('form')) {
      queue.insecureForms += 1;
      scheduleFlush();
    }
  });

  window.addEventListener('load', () => {
    setTimeout(async () => {
      if (document.body) scanSubtree(document.body);

      if (window === window.top) {
        try {
          const localKeys = window.localStorage ? window.localStorage.length : 0;
          const sessionKeys = window.sessionStorage ? window.sessionStorage.length : 0;
          let idbCount = 0;
          if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {
            const dbs = await indexedDB.databases().catch(() => []);
            idbCount = Array.isArray(dbs) ? dbs.length : 0;
          }
          queue.storage = {
            localStorageKeys: localKeys,
            sessionStorageKeys: sessionKeys,
            indexedDbDatabases: idbCount,
          };
          scheduleFlush();
        } catch {
          // Storage access may be denied in sandboxed frames
        }

        // Optional Phase 5 cookie banner helper (runs only after load, only if enabled)
        safeSendMessage({ type: 'PG_GET_CONSENT_CONFIG' }, (res) => {
          if (!res?.enabled || !res.selectors?.platforms) return;
          setTimeout(() => runCookieBannerHelper(res.selectors), 500);
        });
      }
    }, 300);
  });

  function runCookieBannerHelper(config) {
    try {
      for (const platform of config.platforms || []) {
        if (Array.isArray(platform.selectors)) {
          for (const sel of platform.selectors) {
            const btn = document.querySelector(sel);
            if (btn && typeof btn.click === 'function' && btn.offsetParent !== null) {
              btn.click();
              return;
            }
          }
        }
        if (Array.isArray(platform.textPatterns)) {
          const regexes = platform.textPatterns.map((p) => new RegExp(p, 'i'));
          const candidates = document.querySelectorAll('button, a[role="button"], input[type="button"]');
          for (const el of candidates) {
            const text = (el.textContent || el.value || '').trim();
            if (!text || /accept/i.test(text)) continue; // Never click Accept all
            if (regexes.some((rx) => rx.test(text)) && el.offsetParent !== null) {
              el.click();
              return;
            }
          }
        }
      }
    } catch {
      // Never break page
    }
  }
})();
