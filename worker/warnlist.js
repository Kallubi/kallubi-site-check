/* Kallubi Site Check · CERT Polska warning list (https://cert.pl/en/warning-list/).
   - The whole public list is downloaded (hole.cert.pl/domains/v2/domains.txt). The address a visitor checks is
     NEVER sent to CERT Polska: matching happens here, in the Worker.
   - Kept in memory and in the Cache API; refreshed at most every 15 min (in the background while an older copy is
     used). A copy older than 24 h is not used. If no usable copy exists the item says "not available" (never blocks).
   - Matching: the host and its parent domains down to the registrable domain (an entry a.example.com also covers
     b.a.example.com, but never the shorter example.com). Binary search on the sorted text: no big Set, little CPU.
   - Wording: a listing is a report ("reported to CERT Polska"), not proof; no partnership is implied. */
import { registrable } from './analyze.js';

export const CERT_URL = 'https://hole.cert.pl/domains/v2/domains.txt';
const CACHE_KEY = 'https://site-check.cache.invalid/certpl/v1';
const FRESH_MS = 15 * 60 * 1000, MAX_AGE_MS = 24 * 3600 * 1000;
const MIN_BYTES = 50 * 1024, MAX_BYTES = 30 * 1024 * 1024;
const UA = 'KallubiSiteCheck/1.2 (+https://check.kallubi-bsv-explorer.de/)';
let mem = null;          // { text, at, etag, count }
let inflight = null;

function listUrl(env) {
  // local tests only: a list served from 127.0.0.1
  const t = String((env && env.CERTPL_TEST_URL) || '');
  return /^http:\/\/127\.0\.0\.1:\d{2,5}\/[\w./-]*$/.test(t) ? t : CERT_URL;
}
const DOMAIN_LINE = /^[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z0-9-]{1,63}$/;

/* normalise: lower case, trim, drop comments/blank/invalid lines, make sure it is sorted, '\n' separated */
export function prepareList(raw) {
  const t = String(raw || '').replace(/\r/g, '').replace(/\n+$/, '');
  if (t.length < 20) return null;
  // fast path (the normal case): only domain characters, one per line, strictly sorted -> use the text as it is
  let clean = /^[a-z0-9.\-\n]+$/.test(t) && !/\n\n|^\.|\.\n|\n\.|-\n/.test(t);
  let count = 0;
  if (clean) {
    let s = 0, prev = '';
    while (s <= t.length) {
      let e = t.indexOf('\n', s); if (e < 0) e = t.length;
      const l = t.slice(s, e);
      if (l <= prev || l.length > 253 || l.indexOf('.') < 0) { clean = false; break; }
      prev = l; count++; s = e + 1;
    }
  }
  let lines = null;
  if (!clean) {
    lines = [...new Set(t.split('\n').map(l => l.trim().toLowerCase().replace(/\.$/, '')).filter(l => l && !l.startsWith('#') && DOMAIN_LINE.test(l)))].sort();
  }
  const n = clean ? count : lines.length;
  if (n < 100) return null;          // a near-empty list is treated as broken
  return { text: clean ? t : lines.join('\n'), count: n };
}

/* exact line lookup in a sorted '\n'-separated text */
export function inSorted(text, d) {
  let lo = 0, hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const s = text.lastIndexOf('\n', mid - 1) + 1;
    let e = text.indexOf('\n', s); if (e < 0 || e > hi) e = hi;
    const line = text.slice(s, e);
    if (line === d) return true;
    if (line < d) lo = e + 1; else hi = s;
  }
  return false;
}

/* host and parent domains down to the registrable domain */
export function candidates(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!DOMAIN_LINE.test(h)) return [];
  const reg = registrable(h); const out = [h];
  let x = h;
  while (x !== reg && x.includes('.')) { x = x.slice(x.indexOf('.') + 1); out.push(x); if (out.length > 10) break; }
  return out;
}

async function download(env, etag) {
  const ac = new AbortController(); const tm = setTimeout(() => ac.abort('timeout'), 8000);
  try {
    const h = { 'User-Agent': UA, Accept: 'text/plain' }; if (etag) h['If-None-Match'] = etag;
    const r = await fetch(listUrl(env), { headers: h, redirect: 'manual', signal: ac.signal });
    if (r.status === 304) return { notModified: true };
    if (!r.ok) return null;
    const len = Number(r.headers.get('content-length') || 0); if (len > MAX_BYTES) return null;
    const raw = await r.text(); if (raw.length < MIN_BYTES && listUrl(env) === CERT_URL) return null;
    if (raw.length > MAX_BYTES) return null;
    const p = prepareList(raw); if (!p) return null;
    return { ...p, etag: r.headers.get('etag') || '' };
  } catch (e) { return null; } finally { clearTimeout(tm); }
}

async function refresh(env, ctx) {
  const old = mem;
  const got = await download(env, old && old.etag);
  if (got && got.notModified && old) { mem = { ...old, at: Date.now() }; return mem; }
  if (!got || got.notModified) return null;
  mem = { text: got.text, at: Date.now(), etag: got.etag, count: got.count };
  try {
    const put = caches.default.put(new Request(CACHE_KEY), new Response(got.text, { headers: {
      'Content-Type': 'text/plain', 'Cache-Control': 'max-age=86400', 'X-Fetched-At': String(mem.at), 'X-Etag': got.etag, 'X-Count': String(got.count) } }));
    if (ctx && ctx.waitUntil) ctx.waitUntil(put); else await put;
  } catch (e) {}
  return mem;
}

export async function getList(env, ctx) {
  const now = Date.now();
  if (!mem) {
    try {
      const c = await caches.default.match(new Request(CACHE_KEY));
      if (c) { const at = Number(c.headers.get('X-Fetched-At')) || 0; if (now - at < MAX_AGE_MS) mem = { text: await c.text(), at, etag: c.headers.get('X-Etag') || '', count: Number(c.headers.get('X-Count')) || 0 }; }
    } catch (e) {}
  }
  if (mem && now - mem.at < FRESH_MS) return mem;
  if (!inflight) inflight = refresh(env, ctx).finally(() => { inflight = null; });
  if (mem && now - mem.at < MAX_AGE_MS) {            // use the older copy now, refresh in the background
    if (ctx && ctx.waitUntil) ctx.waitUntil(inflight.catch(() => {}));
    return mem;
  }
  mem = null;
  return (await inflight) || null;
}

/* returns { id:'signs.certpl', status, data } */
export async function certItem(hosts, env, ctx) {
  if (env && env.CERTPL_ENABLED === '0') return null;
  const list = await getList(env, ctx);
  if (!list) return { id: 'signs.certpl', status: 'info', data: { unavailable: true } };
  const hits = [];
  for (const h of [...new Set(hosts.map(x => String(x || '').toLowerCase()).filter(Boolean))].slice(0, 8)) {
    for (const c of candidates(h)) if (inSorted(list.text, c)) { hits.push({ host: h.slice(0, 253), entry: c }); break; }
  }
  const data = { listed_at: new Date(list.at).toISOString(), count: list.count };
  return hits.length ? { id: 'signs.certpl', status: 'fail', data: { ...data, hits: hits.slice(0, 5) } } : { id: 'signs.certpl', status: 'pass', data };
}
export function _resetForTests() { mem = null; inflight = null; }
