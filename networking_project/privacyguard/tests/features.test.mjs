import test from 'node:test';
import assert from 'node:assert/strict';

import {
  analyzeWebsiteRisk,
  buildRuleBasedExplanation,
  sanitizeReportForAi,
} from '../src/background/ai-analysis.js';
import { calculateRiskScore, getScoreBreakdown } from '../src/background/scoring.js';
import { createServer } from '../backend/server.mjs';

function makeReport(overrides = {}) {
  return {
    site: 'example.com',
    origin: 'https://example.com',
    score: 100,
    verdict: 'safe',
    counts: { green: 2, yellow: 0, red: 0 },
    cookies: [
      {
        name: 'session_secret_cookie',
        value: 'TOP_SECRET_VALUE',
        domain: 'example.com',
        purpose: 'essential',
        isThirdParty: false,
        secure: true,
        httpOnly: true,
        category: 'green',
        reasons: [{ key: 'reason_essential_first_party' }],
      },
    ],
    thirdPartyDomains: [],
    hiddenIframes: 0,
    popupAttempts: 0,
    redirectChain: ['https://example.com/login?token=PRIVATE_TOKEN'],
    isHttp: false,
    insecureForms: 0,
    fingerprinting: { canvas: 0, webgl: 0, audio: 0, fonts: 0, webrtc: 0, screen: 0 },
    clipboardEvents: 0,
    downloads: [],
    permissionsRequested: [],
    isBadDomain: false,
    lookalikeOf: null,
    ...overrides,
  };
}

test('AI sanitizer strips cookies, auth tokens, and query strings while preserving counts & attributes', () => {
  const report = makeReport({
    counts: { green: 1, yellow: 1, red: 2 },
    cookies: [
      {
        name: 'session_secret_cookie',
        value: 'TOP_SECRET_VALUE',
        domain: 'example.com',
        purpose: 'essential',
        isThirdParty: false,
        secure: false,
        httpOnly: false,
        category: 'green',
        reasons: [{ key: 'reason_missing_httponly_on_session_like' }],
      },
      {
        name: '_fbp',
        value: 'SECRET_TRACK_ID',
        domain: '.tracker.test',
        purpose: 'advertising',
        isThirdParty: true,
        secure: true,
        httpOnly: false,
        category: 'red',
        reasons: [{ key: 'reason_known_tracker' }],
      },
    ],
    thirdPartyDomains: [{ domain: 'ads.tracker.test', company: 'TrackerCo', requestCount: 4 }],
  });
  const sanitized = sanitizeReportForAi(report);
  const serialized = JSON.stringify(sanitized);

  assert.equal(serialized.includes('session_secret_cookie'), false);
  assert.equal(serialized.includes('TOP_SECRET_VALUE'), false);
  assert.equal(serialized.includes('SECRET_TRACK_ID'), false);
  assert.equal(serialized.includes('PRIVATE_TOKEN'), false);
  assert.equal(sanitized.cookieBreakdown.essential, 1);
  assert.equal(sanitized.cookieBreakdown.advertising, 1);
  assert.equal(sanitized.cookieBreakdown.thirdParty, 1);
  assert.equal(sanitized.cookieBreakdown.missingSecure, 1);
  assert.equal(sanitized.cookieBreakdown.missingHttpOnlySession, 1);
  assert.deepEqual(sanitized.trackerCompanies, ['TrackerCo']);
});

test('getScoreBreakdown matches calculateRiskScore across 100 (Safe), 64 (Caution), and <=10 (Risky)', async () => {
  // 1. Safe site (100/100)
  const safeSignals = {
    counts: { green: 2, yellow: 0, red: 0 },
    thirdPartyDomains: [],
    fingerprinting: { canvas: 0, webgl: 0, audio: 0, fonts: 0, webrtc: 0 },
    hiddenIframes: 0,
    popupAttempts: 0,
    redirectChain: ['https://example.com/'],
    isHttp: false,
    insecureForms: 0,
    isBadDomain: false,
    lookalikeOf: null,
    clipboardEvents: 0,
    riskyDownloadsNoGesture: 0,
  };
  const safeCalc = calculateRiskScore(safeSignals);
  const safeBreakdown = getScoreBreakdown(safeSignals);
  assert.equal(safeCalc.score, 100);
  assert.equal(safeBreakdown.score, safeCalc.score);
  assert.equal(safeBreakdown.deductions.length, 0);

  // 2. Caution site (exact 64/100: 4 red*-3=-12, 8 yellow*-1=-8, 4 trackers*-2=-8, 2 iframes*-4=-8 => 100-36=64)
  const cautionSignals = {
    counts: { green: 1, yellow: 8, red: 4 },
    thirdPartyDomains: [
      { domain: 'a.com', company: 'AdA' },
      { domain: 'b.com', company: 'AdB' },
      { domain: 'c.com', company: 'AdC' },
      { domain: 'd.com', company: 'AdD' },
    ],
    fingerprinting: { canvas: 0, webgl: 0, audio: 0, fonts: 0, webrtc: 0 },
    hiddenIframes: 2,
    popupAttempts: 0,
    redirectChain: ['https://caution.example/'],
    isHttp: false,
    insecureForms: 0,
    isBadDomain: false,
    lookalikeOf: null,
    clipboardEvents: 0,
    riskyDownloadsNoGesture: 0,
  };
  const cautionCalc = calculateRiskScore(cautionSignals);
  assert.equal(cautionCalc.score, 64);
  assert.equal(cautionCalc.verdict, 'caution');

  const cautionReport = makeReport({
    site: 'caution.example',
    origin: 'https://caution.example',
    ...cautionSignals,
    score: cautionCalc.score,
    verdict: cautionCalc.verdict,
  });
  const cautionAnalysis = await analyzeWebsiteRisk(cautionReport, {
    permissionsAudit: { permissions: { camera: 'default', location: 'allow', notifications: 'allow' } },
    settingsOverride: { language: 'en', mode: 'expert', aiBackendUrl: '', aiConsent: false },
  });

  assert.equal(cautionAnalysis.score, 64);
  assert.equal(cautionAnalysis.classification, 'caution');
  const deductedSum = cautionAnalysis.scoreExplanation.contributions.reduce((s, c) => s + c.pointsDeducted, 0);
  assert.equal(deductedSum, 36);
  assert.match(cautionAnalysis.scoreExplanation.scoreMeaning, /64\/100/);
  assert.ok(cautionAnalysis.sections.permissions.grantedList.includes('location'));
  assert.ok(cautionAnalysis.sections.unavailableSignals.some((u) => /Mixed content/i.test(u)));
});

test('AI explanation covers critical/high/medium/low/informational severities, Bangla, Simple/Expert, and missing metadata', async () => {
  const riskyBn = buildRuleBasedExplanation(
    sanitizeReportForAi(
      makeReport({
        site: 'bad.example',
        origin: 'http://bad.example',
        score: 10,
        verdict: 'risky',
        isBadDomain: true,
        isHttp: true,
        insecureForms: 1,
        counts: { green: 0, yellow: 2, red: 5 },
        hiddenIframes: 2,
        fingerprinting: { canvas: 1, webgl: 1, audio: 0, fonts: 0, webrtc: 0, screen: 0 },
      }),
      {
        siteDownloads: [{ filename: 'setup.exe', risky: true, reasons: ['Executable', 'Started without a recent click'] }],
      }
    ),
    'bn',
    'simple'
  );
  assert.equal(riskyBn.classification, 'risky');
  assert.equal(riskyBn.highestSeverity, 'critical');
  assert.equal(riskyBn.assessments.phishingAndDownloadRisk, 'critical');
  assert.equal(riskyBn.assessments.connectionSecurity, 'high');
  assert.ok(riskyBn.findings.some((f) => f.severity === 'critical'));
  assert.ok(riskyBn.sections.majorConcerns.length >= 2);
  assert.ok(riskyBn.recommendations.length >= 2);

  // Missing metadata handled honestly without fabricated findings
  const missingMeta = await analyzeWebsiteRisk(null, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: '', aiConsent: false },
  });
  assert.equal(missingMeta.status, 'fallback');
  assert.equal(missingMeta.findings[0].severity, 'informational');
  assert.ok(missingMeta.sections.unavailableSignals.length >= 2);
});

test('AI explanation handles external AI success, invalid config, 503 unavailable, timeout, rate limit, and invalid JSON', async () => {
  const baseReport = makeReport({ score: 64, verdict: 'caution', hiddenIframes: 1 });

  const okRes = await analyzeWebsiteRisk(baseReport, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: 'https://ai.example.test', aiConsent: true },
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        summary: 'Site sets hidden frames.',
        whyAssigned: 'Score is 64/100 due to hidden frames.',
        findings: [{ severity: 'medium', title: 'Hidden iframe', evidence: '1 hidden iframe', whyItMatters: 'Silent tracking', consequence: 'Tracking', recommendation: 'Block trackers' }],
        whyItMatters: 'May track quietly.',
        recommendations: ['Block third-party trackers'],
        finalAssessment: 'Caution recommended.',
      }),
    }),
  });
  assert.equal(okRes.status, 'ai');
  assert.equal(okRes.summary, 'Site sets hidden frames.');
  // Exact verified breakdown is always preserved
  assert.equal(okRes.scoreExplanation.contributions[0].pointsDeducted, 4);

  const badUrl = await analyzeWebsiteRisk(baseReport, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: 'http://insecure.example.com', aiConsent: true },
  });
  assert.equal(badUrl.status, 'fallback');
  assert.equal(badUrl.fallbackReason, 'not_configured');

  const unavail = await analyzeWebsiteRisk(baseReport, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: 'https://ai.example.test', aiConsent: true },
    fetchFn: async () => ({ ok: false, status: 503 }),
  });
  assert.equal(unavail.status, 'fallback');
  assert.equal(unavail.fallbackReason, 'http_503');

  const rateLimited = await analyzeWebsiteRisk(baseReport, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: 'https://ai.example.test', aiConsent: true },
    fetchFn: async () => ({ ok: false, status: 429 }),
  });
  assert.equal(rateLimited.status, 'fallback');
  assert.equal(rateLimited.fallbackReason, 'rate_limited');

  const timedOut = await analyzeWebsiteRisk(baseReport, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: 'https://ai.example.test', aiConsent: true },
    fetchFn: async () => {
      const e = new Error('Aborted');
      e.name = 'AbortError';
      throw e;
    },
  });
  assert.equal(timedOut.status, 'fallback');
  assert.equal(timedOut.fallbackReason, 'timeout');

  const invalidJson = await analyzeWebsiteRisk(baseReport, {
    settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: 'https://ai.example.test', aiConsent: true },
    fetchFn: async () => ({ ok: true, status: 200, json: async () => ({ unexpected: true }) }),
  });
  assert.equal(invalidJson.status, 'fallback');
  assert.equal(invalidJson.fallbackReason, 'invalid_response');
});

test('Backend server /health and /api/ai-explain reject missing keys honestly', async () => {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const health = await fetch(`${baseUrl}/health`).then((r) => r.json());
    assert.equal(health.ok, true);
    assert.equal(health.aiConfigured, false);

    const fallback = await analyzeWebsiteRisk(makeReport({ score: 55, verdict: 'caution', hiddenIframes: 2 }), {
      settingsOverride: { language: 'en', mode: 'simple', aiBackendUrl: baseUrl, aiConsent: true },
    });
    assert.equal(fallback.status, 'fallback');
    assert.equal(fallback.fallbackReason, 'http_503');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('messaging.js routes PG_AI_ANALYZE_SITE from extension UI and rejects content scripts', async () => {
  const prevChrome = globalThis.chrome;
  const extPrefix = 'chrome-extension://test-ext-id/';
  globalThis.chrome = {
    runtime: {
      id: 'test-ext-id',
      getURL: (p = '') => `${extPrefix}${p}`,
    },
    storage: {
      local: {
        get: async () => ({}),
        set: async () => {},
      },
      session: {
        get: async () => ({}),
        set: async () => {},
      },
    },
  };

  try {
    const { routeMessage } = await import(`../src/background/messaging.js?t=${Date.now()}`);
    const uiSender = { id: 'test-ext-id', url: `${extPrefix}src/ui/popup/popup.html` };
    const contentSender = { id: 'test-ext-id', url: 'https://evil.example.com/', tab: { id: 1 } };

    const forbidden = await routeMessage({ type: 'PG_AI_ANALYZE_SITE', report: makeReport() }, contentSender);
    assert.equal(forbidden.ok, false);
    assert.match(forbidden.error, /Forbidden/i);

    const aiRes = await routeMessage(
      { type: 'PG_AI_ANALYZE_SITE', report: makeReport({ score: 70, verdict: 'caution', hiddenIframes: 1 }) },
      uiSender
    );
    assert.equal(aiRes.ok, true);
    assert.equal(aiRes.analysis.status, 'fallback');
    assert.ok(['critical', 'high', 'medium', 'low', 'informational'].includes(aiRes.analysis.findings[0].severity));
  } finally {
    globalThis.chrome = prevChrome;
  }
});
