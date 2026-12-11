/**
 * @fileoverview MAIN world passive observer for PrivacyGuard.
 * Lightly wraps fingerprinting, storage, permission, and popup APIs to count
 * calls without altering page behaviour. Rate-limits messages to the isolated script.
 */
(() => {
  if (window.__pgMainInstalled) return;
  window.__pgMainInstalled = true;

  const MSG_SOURCE = '__pg_main__';
  const pending = {
    fingerprinting: { canvas: 0, webgl: 0, audio: 0, fonts: 0, webrtc: 0, screen: 0 },
    permissionsRequested: new Set(),
    popupAttempts: 0,
    clipboardWithoutGesture: 0,
  };

  let fontCheckCount = 0;
  let flushScheduled = false;
  let lastTrustedEventTime = 0;

  try {
    const markTrusted = (ev) => {
      if (ev && ev.isTrusted) lastTrustedEventTime = Date.now();
    };
    window.addEventListener('pointerdown', markTrusted, true);
    window.addEventListener('click', markTrusted, true);
    window.addEventListener('keydown', markTrusted, true);
    window.addEventListener('submit', markTrusted, true);
  } catch {
    // Ignore
  }

  function scheduleFlush() {
    if (flushScheduled) return;
    flushScheduled = true;
    setTimeout(() => {
      flushScheduled = false;
      try {
        const fp = pending.fingerprinting;
        const hasFp = fp.canvas || fp.webgl || fp.audio || fp.fonts || fp.webrtc || fp.screen;
        const hasPerms = pending.permissionsRequested.size > 0;
        const hasPopups = pending.popupAttempts > 0;
        const hasClip = pending.clipboardWithoutGesture > 0;

        if (!hasFp && !hasPerms && !hasPopups && !hasClip) return;

        window.postMessage(
          {
            source: MSG_SOURCE,
            type: 'signals',
            payload: {
              fingerprinting: { ...fp },
              permissionsRequested: [...pending.permissionsRequested],
              popupAttempts: pending.popupAttempts,
              clipboardEvents: pending.clipboardWithoutGesture,
            },
          },
          '*'
        );

        fp.canvas = 0;
        fp.webgl = 0;
        fp.audio = 0;
        fp.fonts = 0;
        fp.webrtc = 0;
        fp.screen = 0;
        pending.permissionsRequested.clear();
        pending.popupAttempts = 0;
        pending.clipboardWithoutGesture = 0;
      } catch {
        // Never break page
      }
    }, 800);
  }

  function wrapMethod(proto, methodName, onCall) {
    try {
      if (!proto || typeof proto[methodName] !== 'function') return;
      const orig = proto[methodName];
      proto[methodName] = function (...args) {
        try {
          onCall(args, this);
        } catch {
          // Ignore telemetry error
        }
        return orig.apply(this, args);
      };
    } catch {
      // Ignore non-configurable properties
    }
  }

  // 1. Canvas fingerprinting (count once per batch unless repeated)
  let canvasReported = false;
  const markCanvas = () => {
    if (!canvasReported) {
      canvasReported = true;
      pending.fingerprinting.canvas += 1;
      scheduleFlush();
    }
  };
  wrapMethod(HTMLCanvasElement.prototype, 'toDataURL', markCanvas);
  wrapMethod(CanvasRenderingContext2D.prototype, 'getImageData', (args) => {
    // Small 1x1 reads are often benign UI helpers; larger canvas reads signal fingerprinting
    const w = Number(args[2] || 0);
    const h = Number(args[3] || 0);
    if (w >= 16 || h >= 16) markCanvas();
  });

  // 2. WebGL hardware probing
  let webglReported = false;
  const UNMASKED_PARAMS = new Set([0x9245, 0x9246, 0x1f00, 0x1f01]); // UNMASKED_VENDOR/RENDERER, VENDOR, RENDERER
  const onWebglParam = (args) => {
    if (!webglReported && UNMASKED_PARAMS.has(Number(args[0]))) {
      webglReported = true;
      pending.fingerprinting.webgl += 1;
      scheduleFlush();
    }
  };
  if (typeof WebGLRenderingContext !== 'undefined') {
    wrapMethod(WebGLRenderingContext.prototype, 'getParameter', onWebglParam);
  }
  if (typeof WebGL2RenderingContext !== 'undefined') {
    wrapMethod(WebGL2RenderingContext.prototype, 'getParameter', onWebglParam);
  }

  // 3. AudioContext fingerprinting
  let audioReported = false;
  const markAudio = () => {
    if (!audioReported) {
      audioReported = true;
      pending.fingerprinting.audio += 1;
      scheduleFlush();
    }
  };
  if (typeof OfflineAudioContext !== 'undefined') {
    wrapMethod(OfflineAudioContext.prototype, 'startRendering', markAudio);
  }
  if (typeof AnalyserNode !== 'undefined') {
    wrapMethod(AnalyserNode.prototype, 'getFloatFrequencyData', markAudio);
  }

  // 4. Font enumeration probing (only flag when > 8 checks happen on a page)
  let fontsReported = false;
  if (document.fonts && typeof document.fonts.check === 'function') {
    wrapMethod(Object.getPrototypeOf(document.fonts), 'check', () => {
      fontCheckCount++;
      if (!fontsReported && fontCheckCount >= 8) {
        fontsReported = true;
        pending.fingerprinting.fonts += 1;
        scheduleFlush();
      }
    });
  }

  // 5. WebRTC IP probe
  let webrtcReported = false;
  if (typeof RTCPeerConnection !== 'undefined') {
    wrapMethod(RTCPeerConnection.prototype, 'createDataChannel', () => {
      if (!webrtcReported) {
        webrtcReported = true;
        pending.fingerprinting.webrtc += 1;
        scheduleFlush();
      }
    });
    wrapMethod(RTCPeerConnection.prototype, 'createOffer', () => {
      if (!webrtcReported) {
        webrtcReported = true;
        pending.fingerprinting.webrtc += 1;
        scheduleFlush();
      }
    });
  }

  // 6. Permission & device enumeration queries
  if (navigator.mediaDevices && typeof navigator.mediaDevices.enumerateDevices === 'function') {
    wrapMethod(Object.getPrototypeOf(navigator.mediaDevices), 'enumerateDevices', () => {
      pending.permissionsRequested.add('mediaDevices');
      scheduleFlush();
    });
  }
  if (navigator.permissions && typeof navigator.permissions.query === 'function') {
    wrapMethod(Object.getPrototypeOf(navigator.permissions), 'query', (args) => {
      const name = args[0]?.name;
      if (typeof name === 'string') {
        pending.permissionsRequested.add(name);
        scheduleFlush();
      }
    });
  }
  if (typeof Notification !== 'undefined' && typeof Notification.requestPermission === 'function') {
    const origReq = Notification.requestPermission.bind(Notification);
    Notification.requestPermission = function (...args) {
      try {
        pending.permissionsRequested.add('notifications');
        scheduleFlush();
      } catch {
        // Ignore
      }
      return origReq(...args);
    };
  }

  // 7. Unrequested window.open / anchor auto-click
  const origOpen = window.open;
  if (typeof origOpen === 'function') {
    window.open = function (...args) {
      try {
        if (Date.now() - lastTrustedEventTime > 1500) {
          pending.popupAttempts += 1;
          scheduleFlush();
        }
      } catch {
        // Ignore
      }
      return origOpen.apply(this, args);
    };
  }

  wrapMethod(HTMLAnchorElement.prototype, 'click', () => {
    if (Date.now() - lastTrustedEventTime > 1500) {
      pending.popupAttempts += 1;
      scheduleFlush();
    }
  });

  // 8. Clipboard write without user gesture
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    wrapMethod(Object.getPrototypeOf(navigator.clipboard), 'writeText', () => {
      if (Date.now() - lastTrustedEventTime > 1500) {
        pending.clipboardWithoutGesture += 1;
        scheduleFlush();
      }
    });
  }
})();
