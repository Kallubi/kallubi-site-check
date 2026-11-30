/* Kallubi Site Check · Cloudflare Worker (v1.2.0).
   - GET  /              static page (site/), CSP as HTTP header with per-response nonce, HSTS
   - GET  /api/status    { enabled, limit, remaining, turnstile_sitekey }  (counts nothing)
   - POST /api/check     { url, ts }  -> passive report (see checks.js)
   Privacy: no IPs, URLs or results are logged. The visitor limit uses a salted SHA-256 of the
   visitor IP; the salt is random per UTC day and deleted with the day's rows (same model as Ask Kallubi).
   Abuse protection: same-origin only, Cloudflare Turnstile (when configured), per-visitor daily limit,
   per-target-host hourly limit, global daily cap, 10-minute result cache per URL, kill switch CHECK_ENABLED. */
import { runCheck } from './checks.js';
import { normalizeInput, GuardError, visitorBucket } from './netguard.js';
import { certItem } from './warnlist.js';
import { safeBrowsingItem } from './safebrowsing.js';
import { score } from './analyze.js';

const LIMIT_VISITOR_DAY = 20;     // fresh checks per visitor per UTC day
const LIMIT_HOST_HOUR = 12;       // fresh checks of one target host per hour (protects the checked site)
const LIMIT_GLOBAL_DAY = 3000;    // all fresh checks per UTC day
const CACHE_TTL_S = 600;          // same URL within 10 min -> cached report, the site is not loaded again
const MAX_BODY = 4096;
const TURNSTILE_VERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const TURNSTILE_ACTION = 'site-check';

const BASE = {
  'Strict-Transport-Security': 'max-age=31536000',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'X-Frame-Options': 'DENY',
};
const API_HEADERS = Object.assign({}, BASE, {
  'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'", 'Cross-Origin-Resource-Policy': 'same-origin',
});
const json = (status, obj, extra) => new Response(JSON.stringify(obj), { status, headers: Object.assign({}, API_HEADERS, extra || {}) });
const err = (status, code, extra) => json(status, { ok: false, error: code }, extra);

function ownHosts(env, url) {
  return [url.hostname.toLowerCase(), ...String(env.OWN_HOSTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)];
}
function sameOrigin(request, url) {
  const o = request.headers.get('Origin');
  if (o) return o === url.origin;
  const sf = request.headers.get('Sec-Fetch-Site');
  return !sf || sf === 'same-origin';
}
async function sha(s) { return [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))].map(b => b.toString(16).padStart(2, '0')).join(''); }

/* ---- HTML with CSP header + nonce ---- */
function nonce() { const b = crypto.getRandomValues(new Uint8Array(16)); return btoa(String.fromCharCode(...b)).replace(/=+$/, ''); }
const CSP = (n, plainLocal) => [
  "default-src 'none'", "script-src 'self' 'nonce-" + n + "' https://challenges.cloudflare.com", "style-src 'self'",
  "img-src 'self' data:", "font-src 'self'", "connect-src 'self'", "frame-src https://challenges.cloudflare.com",
  "manifest-src 'self'", "base-uri 'none'", "form-action 'self'", "object-src 'none'", "frame-ancestors 'none'",
  // upgrade-insecure-requests only on https: WebKit would otherwise upgrade local http://127.0.0.1 tests (production is always https)
  ...(plainLocal ? [] : ['upgrade-insecure-requests']),
].join('; ');
async function serveAsset(request, env) {
  let res = await env.ASSETS.fetch(request);
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(BASE)) headers.set(k, v);
  const ct = headers.get('Content-Type') || '';
  if (!/text\/html/i.test(ct)) {
    if (!headers.has('Content-Security-Policy')) headers.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    return new Response(res.body, { status: res.status, headers });
  }
  if (res.status === 304) res = await env.ASSETS.fetch(new Request(request.url, { method: 'GET' }));
  const n = nonce();
  let html = await res.text();
  html = html.replace(/<meta\b(?=[^>]*http-equiv=["']Content-Security-Policy["'])[^>]*>/i, '');
  const u = new URL(request.url);
  headers.set('Content-Security-Policy', CSP(n, u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')));
  headers.set('Cache-Control', 'private, no-cache'); headers.delete('ETag'); headers.delete('Content-Length');
  return new Response(html, { status: res.status, headers });
}

/* ---- API ---- */
async function rl(env, path, body) {
  if (!env.RL) return { ok: true, remaining: LIMIT_VISITOR_DAY, missing: true };
  const stub = env.RL.get(env.RL.idFromName('site-check-v1'));
  const r = await stub.fetch('https://rl' + path, { method: 'POST', body: JSON.stringify(body) });
  return r.json();
}
async function turnstileOk(env, token, request) {
  const fd = new FormData(); fd.append('secret', env.TURNSTILE_SECRET); fd.append('response', token);
  const ip = request.headers.get('CF-Connecting-IP'); if (ip) fd.append('remoteip', ip);
  fd.append('idempotency_key', crypto.randomUUID());
  const ac = new AbortController(); const tm = setTimeout(() => ac.abort('timeout'), 5000);
  let v = null;
  try { const r = await fetch(TURNSTILE_VERIFY, { method: 'POST', body: fd, signal: ac.signal }); v = await r.json().catch(() => null); }
  catch (e) { return false; } finally { clearTimeout(tm); }   // fail closed
  if (!v || v.success !== true) return false;
  // token must have been issued for this site and this widget action (stops tokens farmed on other sites)
  if (env.TURNSTILE_HOSTNAME && v.hostname !== env.TURNSTILE_HOSTNAME) return false;
  if (v.action && v.action !== TURNSTILE_ACTION) return false;
  return true;
}
/* Live warning lists are merged into every answer (fresh or cached): CERT Polska (always, list matched locally)
   and Google Safe Browsing (only with GOOGLE_SAFE_BROWSING_KEY; a warning only while Google's cache time is valid). */
function hostsOf(rep) {
  const out = [];
  for (const u of [rep.target.input, ...(rep.target.hops || []).map(h => h.url), rep.target.final]) { try { out.push(new URL(u).hostname); } catch (e) {} }
  return out;
}
async function withSafeBrowsing(rep, env, ctx) {
  const signs = rep.categories.find(c => c.id === 'signs');
  const [cert, gsb] = await Promise.all([
    certItem(hostsOf(rep), env, ctx).catch(() => ({ id: 'signs.certpl', status: 'info', data: { unavailable: true } })),
    env.GOOGLE_SAFE_BROWSING_KEY ? safeBrowsingItem([rep.target.input, ...(rep.target.hops || []).map(h => h.url), rep.target.final], env, ctx, sha) : null,
  ]);
  if (signs) {
    signs.items = signs.items.filter(i => i.id !== 'signs.gsb' && i.id !== 'signs.certpl');
    if (gsb) signs.items.unshift(gsb);
    if (cert) signs.items.unshift(cert);
  }
  rep.verdict = score(rep.categories).verdict;
  return rep;
}

async function handleApi(request, env, url, ctx) {
  const enabled = env.CHECK_ENABLED === '1';
  const tsKey = env.TURNSTILE_SITEKEY && env.TURNSTILE_SECRET ? env.TURNSTILE_SITEKEY : null;
  // production sets REQUIRE_TURNSTILE=1: a forgotten secret then pauses the tool instead of running it unprotected (fail closed)
  const tsMissing = env.REQUIRE_TURNSTILE === '1' && !tsKey;
  const visitor = visitorBucket(request.headers.get('CF-Connecting-IP') || 'local');
  if (url.pathname === '/api/status') {
    if (request.method !== 'GET') return err(405, 'method');
    const q = await rl(env, '/peek', { v: visitor });
    return json(200, { ok: true, enabled: enabled && !tsMissing, limit: parseInt(env.LIMIT_VISITOR_DAY || '', 10) || LIMIT_VISITOR_DAY, remaining: q.remaining, turnstile_sitekey: tsKey, cache_minutes: CACHE_TTL_S / 60, probes: env.EXPOSED_PROBES === '1', safe_browsing: !!env.GOOGLE_SAFE_BROWSING_KEY });
  }
  if (url.pathname !== '/api/check') return err(404, 'not_found');
  if (request.method !== 'POST') return err(405, 'method', { Allow: 'POST' });
  if (!sameOrigin(request, url)) return err(403, 'origin');
  if (!enabled || tsMissing) return err(503, 'disabled');
  if (!/application\/json/i.test(request.headers.get('Content-Type') || '')) return err(415, 'content_type');
  const raw = await request.text();
  if (raw.length > MAX_BODY) return err(413, 'too_large');
  let body; try { body = JSON.parse(raw); } catch (e) { return err(400, 'bad_json'); }
  let target;
  try { target = normalizeInput(body && body.url, ownHosts(env, url)); }
  catch (e) { return err(400, e instanceof GuardError ? e.code : 'url_invalid'); }

  if (tsKey) {
    const tok = String((body && body.ts) || '');
    if (!tok || tok.length > 2048) return err(403, 'turnstile_required');
    if (!(await turnstileOk(env, tok, request))) return err(403, 'turnstile_failed');
  }
  const cache = caches.default;
  const key = new Request('https://site-check.cache.invalid/r/' + (await sha(target.href)) + '?v=2');
  const hit = await cache.match(key);
  if (hit) {
    const rep = await hit.json(); rep.cached = true;
    const q = await rl(env, '/peek', { v: visitor });
    rep.remaining = q.remaining;
    return json(200, await withSafeBrowsing(rep, env, ctx));
  }
  const q = await rl(env, '/hit', { v: visitor, h: target.hostname.toLowerCase() });
  if (!q.ok) return err(429, q.reason || 'limit', q.retryAfter ? { 'Retry-After': String(q.retryAfter) } : undefined);
  try {
    const rep = await Promise.race([
      runCheck(target, env, ownHosts(env, url)),
      new Promise((_, no) => setTimeout(() => no(new GuardError('check_timeout')), 28000)),
    ]);
    rep.cached = false; rep.remaining = q.remaining;
    ctx.waitUntil(cache.put(key, new Response(JSON.stringify(rep), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=' + CACHE_TTL_S } })));   // stored without Safe Browsing
    return json(200, await withSafeBrowsing(structuredClone(rep), env, ctx));
  } catch (e) {
    return err(e instanceof GuardError ? (/^(dns_|host_|ip_)/.test(e.code) ? 400 : 502) : 500, e instanceof GuardError ? e.code : 'internal');
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      try { return await handleApi(request, env, url, ctx); } catch (e) { return err(500, 'internal'); }
    }
    if (!['GET', 'HEAD'].includes(request.method)) return new Response('Method not allowed', { status: 405, headers: BASE });
    if (url.pathname === '/check' || url.pathname === '/check/') return new Response(null, { status: 301, headers: Object.assign({ Location: '/' + url.search }, BASE) });
    return serveAsset(request, env);
  },
};

/* ---- rate limiter (SQLite Durable Object, nothing personal stored) ---- */
export class RateLimiter {
  constructor(state, env) {
    this.sql = state.storage.sql;
    this.limit = parseInt((env && env.LIMIT_VISITOR_DAY) || '', 10) || LIMIT_VISITOR_DAY;   // override only for local tests
    this.sql.exec('CREATE TABLE IF NOT EXISTS day (d TEXT PRIMARY KEY, salt TEXT, total INTEGER)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS hits (d TEXT, h TEXT, n INTEGER, PRIMARY KEY (d, h))');
    this.sql.exec('CREATE TABLE IF NOT EXISTS hosts (hr TEXT, h TEXT, n INTEGER, PRIMARY KEY (hr, h))');
  }
  async fetch(request) {
    const path = new URL(request.url).pathname;
    const body = await request.json().catch(() => ({}));
    const now = new Date(); const d = now.toISOString().slice(0, 10); const hr = now.toISOString().slice(0, 13);
    const retryDay = Math.ceil((Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1) - now.getTime()) / 1000);
    this.sql.exec('DELETE FROM hits WHERE d <> ?', d);
    this.sql.exec('DELETE FROM day WHERE d <> ?', d);
    this.sql.exec('DELETE FROM hosts WHERE hr <> ?', hr);
    let row = this.sql.exec('SELECT salt, total FROM day WHERE d = ?', d).toArray()[0];
    if (!row) {
      const salt = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('');
      this.sql.exec('INSERT INTO day (d, salt, total) VALUES (?, ?, 0)', d, salt); row = { salt, total: 0 };
    }
    const h = await sha(row.salt + '|v|' + String(body.v));
    const mine = this.sql.exec('SELECT n FROM hits WHERE d = ? AND h = ?', d, h).toArray()[0];
    const n = mine ? mine.n : 0;
    const remaining = Math.max(0, this.limit - n);
    if (path === '/peek') return Response.json({ remaining });
    if (path !== '/hit') return Response.json({ ok: false, reason: 'bad_path' });
    if (row.total >= LIMIT_GLOBAL_DAY) return Response.json({ ok: false, reason: 'limit_global', retryAfter: retryDay, remaining });
    if (remaining <= 0) return Response.json({ ok: false, reason: 'limit_visitor', retryAfter: retryDay, remaining });
    const hh = await sha(row.salt + '|h|' + String(body.h || ''));
    const hostRow = this.sql.exec('SELECT n FROM hosts WHERE hr = ? AND h = ?', hr, hh).toArray()[0];
    if (hostRow && hostRow.n >= LIMIT_HOST_HOUR) return Response.json({ ok: false, reason: 'limit_host', retryAfter: 3600 - now.getUTCMinutes() * 60 - now.getUTCSeconds(), remaining });
    this.sql.exec('UPDATE day SET total = total + 1 WHERE d = ?', d);
    this.sql.exec('INSERT INTO hits (d, h, n) VALUES (?, ?, 1) ON CONFLICT(d, h) DO UPDATE SET n = n + 1', d, h);
    this.sql.exec('INSERT INTO hosts (hr, h, n) VALUES (?, ?, 1) ON CONFLICT(hr, h) DO UPDATE SET n = n + 1', hr, hh);
    return Response.json({ ok: true, remaining: remaining - 1 });
  }
}
