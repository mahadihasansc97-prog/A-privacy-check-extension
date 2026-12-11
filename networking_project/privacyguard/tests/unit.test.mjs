import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  classifyCookie,
  getCookieDbIndex,
  getRegistrableDomain,
  getTrackersMap,
} from '../src/background/classifier.js';
import { calculateRiskScore } from '../src/background/scoring.js';
import { assessUrlSafety, detectLookalikeBrand, getBadDomainsSet } from '../src/background/phishing.js';
import { assessDownloadRisk } from '../src/background/downloads.js';
import { maskUrl } from '../src/background/storage.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('manifest.json and PNG icons exist and are valid MV3', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.minimum_chrome_version, '111');
  assert.equal(manifest.default_locale, 'en');
  assert.equal(manifest.background.type, 'module');
  assert.equal(manifest.content_scripts.length, 2);
  assert.equal(manifest.content_scripts[1].world, 'MAIN');
  for (const size of [16, 32, 48, 128]) {
    assert.ok(fs.existsSync(path.join(ROOT, 'icons', `icon-${size}.png`)), `Missing icon-${size}.png`);
  }
});

test('en and bn locales have exact key parity and valid JSON', () => {
  const en = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/en/messages.json'), 'utf8'));
  const bn = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/bn/messages.json'), 'utf8'));
  const enKeys = Object.keys(en).sort();
  const bnKeys = Object.keys(bn).sort();
  assert.deepEqual(bnKeys, enKeys);
  for (const k of enKeys) {
    assert.ok(en[k].message.length > 0, `Empty en message for ${k}`);
    assert.ok(bn[k].message.length > 0, `Empty bn message for ${k}`);
  }
});

test('bundled open-source datasets and DNR rules are non-empty and valid', async () => {
  const trackers = await getTrackersMap();
  assert.ok(Object.keys(trackers).length > 1000, 'Expected real Disconnect tracker list');

  const cookieIndex = await getCookieDbIndex();
  assert.ok(cookieIndex.exact.size + cookieIndex.prefixes.length > 1000, 'Expected real Open Cookie Database');

  const badSet = await getBadDomainsSet();
  assert.ok(badSet.size > 5000, 'Expected real URLhaus/Phishing.Database domain set');

  const dnrRules = JSON.parse(fs.readFileSync(path.join(ROOT, 'rules/tracker-rules.json'), 'utf8'));
  assert.ok(Array.isArray(dnrRules) && dnrRules.length > 1000);
  assert.equal(dnrRules[0].action.type, 'block');
});

test('getRegistrableDomain handles .bd and multi-part public suffixes', () => {
  assert.equal(getRegistrableDomain('www.prothomalo.com'), 'prothomalo.com');
  assert.equal(getRegistrableDomain('mail.example.com.bd'), 'example.com.bd');
  assert.equal(getRegistrableDomain('portal.gov.bd'), 'portal.gov.bd');
  assert.equal(getRegistrableDomain('sub.dept.edu.bd'), 'dept.edu.bd');
  assert.equal(getRegistrableDomain('shop.bbc.co.uk'), 'bbc.co.uk');
});

test('classifyCookie protects essential first-party auth cookies and flags trackers red', async () => {
  const sessionCookie = await classifyCookie(
    {
      name: 'session_id',
      domain: 'bank.com.bd',
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'lax',
      session: true,
    },
    'app.bank.com.bd'
  );
  assert.equal(sessionCookie.category, 'green');
  assert.equal(sessionCookie.purpose, 'essential');
  assert.equal(sessionCookie.isThirdParty, false);
  assert.equal(sessionCookie.protected, true);

  const trackerCookie = await classifyCookie(
    {
      name: '_fbp',
      domain: '.doubleclick.net',
      path: '/',
      secure: true,
      httpOnly: false,
      sameSite: 'no_restriction',
      session: false,
      expirationDate: Date.now() / 1000 + 86400 * 90,
    },
    'news.com.bd'
  );
  assert.equal(trackerCookie.category, 'red');
  assert.equal(trackerCookie.isThirdParty, true);

  const whitelistedCookie = await classifyCookie(
    {
      name: '_fbp',
      domain: '.doubleclick.net',
      path: '/',
      secure: true,
      httpOnly: false,
      sameSite: 'no_restriction',
      session: false,
    },
    'news.com.bd',
    { isWhitelisted: true }
  );
  assert.equal(whitelistedCookie.category, 'red');
  assert.equal(whitelistedCookie.protected, true);
});

test('calculateRiskScore caps deductions and clamps bad domains to <= 10', () => {
  const clean = calculateRiskScore({
    counts: { green: 3, yellow: 0, red: 0 },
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
  });
  assert.equal(clean.score, 100);
  assert.equal(clean.verdict, 'safe');

  const risky = calculateRiskScore({
    counts: { green: 0, yellow: 2, red: 12 }, // red capped at 24
    thirdPartyDomains: Array.from({ length: 15 }, (_, i) => ({ domain: `t${i}.com`, company: 'AdCo' })), // capped at 20
    fingerprinting: { canvas: 1, webgl: 1, audio: 0, fonts: 0, webrtc: 1 }, // 6+4+6 = 16
    hiddenIframes: 5, // capped at 12
    popupAttempts: 0,
    redirectChain: ['a', 'b', 'c', 'd'], // > 3 hops -> 8
    isHttp: true, // 15
    insecureForms: 0,
    isBadDomain: true,
    lookalikeOf: null,
    clipboardEvents: 0,
    riskyDownloadsNoGesture: 0,
  });
  assert.ok(risky.score <= 10);
  assert.equal(risky.verdict, 'risky');
  assert.equal(risky.scoreReasons.length, 3);
});

test('phishing heuristics catch look-alike domains and offline bad domains', async () => {
  assert.equal(detectLookalikeBrand('paypa1.com'), 'paypal');
  assert.equal(detectLookalikeBrand('bkash.evil.xyz'), 'bkash');
  assert.equal(detectLookalikeBrand('bkash.com'), null);

  const lookalikeRes = await assessUrlSafety('https://paypa1.com/signin');
  assert.equal(lookalikeRes.lookalikeOf, 'paypal');
  assert.equal(lookalikeRes.shouldWarn, true);

  const badSet = await getBadDomainsSet();
  const sampleBad = badSet.values().next().value;
  const badRes = await assessUrlSafety(`https://${sampleBad}/login`);
  assert.equal(badRes.isBadDomain, true);
  assert.equal(badRes.shouldWarn, true);
});

test('assessDownloadRisk flags executable, double extension, and MIME mismatch', async () => {
  const res = await assessDownloadRisk(
    { filename: 'invoice.pdf.exe', mime: 'application/pdf', url: 'https://example.com/invoice.pdf.exe' },
    { noRecentGesture: true, longRedirectChain: false, isBadHost: false }
  );
  assert.equal(res.risky, true);
  assert.ok(res.reasons.some((r) => r.includes('.exe')));
  assert.ok(res.reasons.some((r) => r.includes('double extension')));
  assert.ok(res.reasons.some((r) => r.includes('MIME')));
});

test('maskUrl strips query parameters and fragments', () => {
  assert.equal(
    maskUrl('https://example.com/auth/callback?token=secret123&user=alice#frag'),
    'https://example.com/auth/callback'
  );
});
