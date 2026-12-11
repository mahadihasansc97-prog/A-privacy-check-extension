/**
 * @fileoverview Secure, zero-dependency backend proxy for PrivacyGuard AI Security Analysis.
 * Keeps AI provider API keys strictly server-side.
 */

import http from 'node:http';

const PORT = Number(process.env.PORT || 8787);
const AI_API_KEY = process.env.AI_API_KEY || '';
const AI_API_BASE = (process.env.AI_API_BASE || 'https://api.openai.com/v1').replace(/\/+$/, '');
const AI_MODEL = process.env.AI_MODEL || 'gpt-4o-mini';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';

const rateBucket = new Map();

function checkRateLimit(ip, limitPerMin = 30) {
  const now = Date.now();
  const entry = rateBucket.get(ip) || { count: 0, resetAt: now + 60000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 60000;
  }
  entry.count++;
  rateBucket.set(ip, entry);
  return entry.count <= limitPerMin;
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    ...extraHeaders,
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 32768) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new Error('Payload too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

async function handleAiExplain(req, res) {
  if (!AI_API_KEY) {
    return sendJson(res, 503, { error: 'AI provider API key not configured on backend.' });
  }
  const body = await readJsonBody(req);
  const meta = body?.metadata;
  const language = body?.language === 'bn' ? 'Bangla (natural everyday Bengali)' : 'English';
  const mode = body?.mode === 'expert' ? 'Expert' : 'Simple';

  if (!meta || typeof meta !== 'object' || typeof meta.website !== 'string') {
    return sendJson(res, 400, { error: 'Missing sanitized metadata.' });
  }

  const cleanMeta = {
    website: String(meta.website).slice(0, 120),
    score: Number(meta.score),
    classification: String(meta.classification),
    cookieCounts: meta.cookieCounts,
    cookieBreakdown: meta.cookieBreakdown || null,
    thirdPartyCount: Number(meta.thirdPartyCount || 0),
    knownTrackerCount: Number(meta.knownTrackerCount || 0),
    trackerCompanies: Array.isArray(meta.trackerCompanies) ? meta.trackerCompanies.slice(0, 8) : [],
    hiddenIframes: Number(meta.hiddenIframes || 0),
    popupAttempts: Number(meta.popupAttempts || 0),
    redirectHopCount: Number(meta.redirectHopCount || 0),
    isHttp: Boolean(meta.isHttp),
    insecureForms: Number(meta.insecureForms || 0),
    fingerprintingSignals: Array.isArray(meta.fingerprintingSignals) ? meta.fingerprintingSignals : [],
    clipboardEvents: Number(meta.clipboardEvents || 0),
    riskyDownloadCount: Number(meta.riskyDownloadCount || 0),
    permissionsRequested: Array.isArray(meta.permissionsRequested) ? meta.permissionsRequested.slice(0, 8) : [],
    contentSettings: meta.contentSettings || null,
    isBadDomain: Boolean(meta.isBadDomain),
    lookalikeOf: meta.lookalikeOf ? String(meta.lookalikeOf) : null,
    scoreBreakdown: meta.scoreBreakdown || null,
  };

  const systemPrompt = [
    'You are PrivacyGuard AI Security Analyst.',
    `Write in ${language} at ${mode} reading level.`,
    'Explain ONLY the provided verified browser detection metadata and exact scoreBreakdown points. Do NOT invent findings, point weights, or claim access to device files.',
    'Respond strictly as valid JSON with keys:',
    '{ "summary": string, "whyAssigned": string, "scoreSensitivity": string, "findings": [{ "severity": "critical"|"high"|"medium"|"low"|"informational", "title": string, "evidence": string, "whyItMatters": string, "consequence": string, "recommendation": string }], "whyItMatters": string, "recommendations": [string], "finalAssessment": string }',
  ].join(' ');

  const upstreamRes = await fetch(`${AI_API_BASE}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${AI_API_KEY}`,
    },
    body: JSON.stringify({
      model: AI_MODEL,
      temperature: 0.2,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: JSON.stringify(cleanMeta) },
      ],
    }),
  });

  if (upstreamRes.status === 429) {
    return sendJson(res, 429, { error: 'Upstream AI rate limit reached.' });
  }
  if (!upstreamRes.ok) {
    return sendJson(res, 502, { error: `Upstream AI error (${upstreamRes.status}).` });
  }

  const aiJson = await upstreamRes.json();
  const content = aiJson?.choices?.[0]?.message?.content;
  if (!content) {
    return sendJson(res, 502, { error: 'Empty AI response.' });
  }
  const parsed = JSON.parse(content);
  return sendJson(res, 200, parsed);
}

export function createServer() {
  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
        'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      return res.end();
    }

    const ip = req.socket?.remoteAddress || 'unknown';
    if (!checkRateLimit(ip)) {
      return sendJson(res, 429, { error: 'Too many requests' }, { 'Retry-After': '60' });
    }

    try {
      const reqPath = (req.url || '/').split('?')[0];
      if (req.method === 'GET' && reqPath === '/health') {
        return sendJson(res, 200, {
          ok: true,
          aiConfigured: Boolean(AI_API_KEY),
        });
      }
      if (req.method === 'POST' && reqPath === '/api/ai-explain') {
        return await handleAiExplain(req, res);
      }
      return sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      return sendJson(res, 500, { error: err?.message || 'Internal server error' });
    }
  });
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/'))) {
  createServer().listen(PORT, '127.0.0.1', () => {
    console.log(`PrivacyGuard AI backend listening on http://127.0.0.1:${PORT}`);
  });
}
