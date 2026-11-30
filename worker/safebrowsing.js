/* Kallubi Site Check · Google Safe Browsing (server side only).
   - Key only as Worker secret GOOGLE_SAFE_BROWSING_KEY, sent in the X-Goog-Api-Key header (never in a URL, never to the browser).
   - Primary: Safe Browsing v5 urls:search (v4 support ends 31.03.2027). Fallback: v4 threatMatches:find (Lookup API).
   - Only origin + path are sent (no query string, no fragment): tokens in a pasted link never reach Google.
   - Results are cached for exactly the time Google allows (cacheDuration; "nothing found" at most 30 min, Google allows up to 24 h).
     A warning is only shown while that cache entry is valid (Google usage rules, "Age of data and usage").
   - Missing key, quota or network error -> status 'info' with { unavailable: reason }. Never blocks a check. */
const V5 = 'https://safebrowsing.googleapis.com/v5/urls:search';
const V4 = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
const TYPES = ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'];
const CLEAN_MAX_S = 1800, MATCH_MAX_S = 86400, MIN_S = 60;

export function sbUrls(list) {
  const out = [];
  for (const raw of list) {
    try { const u = new URL(raw); if (u.protocol !== 'https:' && u.protocol !== 'http:') continue; const s = u.origin + u.pathname; if (!out.includes(s)) out.push(s.slice(0, 1000)); } catch (e) {}
    if (out.length >= 8) break;
  }
  return out;
}
export function parseDuration(s) { const m = /^(\d{1,7})(?:\.\d+)?s$/.exec(String(s || '')); return m ? parseInt(m[1], 10) : 0; }

function endpoint(env, path) {
  // local tests only: a mock on 127.0.0.1 (can never send the key anywhere else)
  const t = String(env.GSB_TEST_ENDPOINT || '');
  return /^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(t) ? t + path : null;
}
async function call(url, init, ms) {
  const ac = new AbortController(); const tm = setTimeout(() => ac.abort('timeout'), ms);
  try { return await fetch(url, Object.assign({}, init, { signal: ac.signal })); } finally { clearTimeout(tm); }
}
async function lookupV5(urls, key, env) {   // note: v5 answers protobuf unless alt=json
  const q = urls.map(u => 'urls=' + encodeURIComponent(u)).join('&');
  const r = await call((endpoint(env, '/v5/urls:search') || V5) + '?' + q + '&alt=json', { headers: { 'X-Goog-Api-Key': key, 'User-Agent': 'KallubiSiteCheck/1.1', Accept: 'application/json' } }, 4000);
  if (r.status === 404 || r.status === 501) return { fallback: true };
  if (!r.ok) return { error: r.status === 429 ? 'quota' : (r.status === 400 || r.status === 403) ? 'key' : 'service' };
  const j = await r.json().catch(() => null); if (!j || typeof j !== 'object') return { error: 'service' };
  const threats = (Array.isArray(j.threats) ? j.threats : []).map(t => ({ url: String(t.url || '').slice(0, 300), types: (t.threatTypes || []).filter(x => TYPES.includes(x)) })).filter(t => t.types.length);
  return { threats, ttl: parseDuration(j.cacheDuration) };
}
async function lookupV4(urls, key, env) {
  const body = { client: { clientId: 'kallubi-site-check', clientVersion: '1.1.0' }, threatInfo: { threatTypes: TYPES, platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: urls.map(url => ({ url })) } };
  const r = await call(endpoint(env, '/v4/threatMatches:find') || V4, { method: 'POST', headers: { 'X-Goog-Api-Key': key, 'Content-Type': 'application/json', 'User-Agent': 'KallubiSiteCheck/1.1' }, body: JSON.stringify(body) }, 4000);
  if (!r.ok) return { error: r.status === 429 ? 'quota' : (r.status === 400 || r.status === 403) ? 'key' : 'service' };
  const j = await r.json().catch(() => null); if (!j || typeof j !== 'object') return { error: 'service' };
  const by = new Map(); let ttl = 0;
  for (const m of (Array.isArray(j.matches) ? j.matches : [])) {
    if (!TYPES.includes(m.threatType)) continue;
    const u = String((m.threat && m.threat.url) || '').slice(0, 300);
    by.set(u, [...new Set([...(by.get(u) || []), m.threatType])]);
    const d = parseDuration(m.cacheDuration); ttl = ttl ? Math.min(ttl, d || ttl) : d;
  }
  return { threats: [...by].map(([url, types]) => ({ url, types })), ttl: ttl || 300 };
}

/* returns { id:'signs.gsb', status, data } ; data.expires = ISO time until which a warning may be shown */
export async function safeBrowsingItem(rawUrls, env, ctx, sha) {
  const key = env.GOOGLE_SAFE_BROWSING_KEY;
  if (!key) return { id: 'signs.gsb', status: 'info', data: { unavailable: 'not_configured' } };
  const urls = sbUrls(rawUrls);
  if (!urls.length) return { id: 'signs.gsb', status: 'info', data: { unavailable: 'service' } };
  const cache = caches.default;
  const ck = new Request('https://site-check.cache.invalid/gsb/' + (await sha(urls.join('\n'))) + '?v=1');
  const now = Date.now();
  try {
    const hit = await cache.match(ck);
    if (hit) { const c = await hit.json(); if (c && Date.parse(c.expires) > now) return itemOf(c); }
  } catch (e) {}
  let res;
  try {
    res = await lookupV5(urls, key, env);
    if (res.fallback) res = await lookupV4(urls, key, env);
  } catch (e) { res = { error: 'service' }; }
  if (res.error) return { id: 'signs.gsb', status: 'info', data: { unavailable: res.error } };
  const ttl = res.threats.length ? Math.min(Math.max(res.ttl || 300, MIN_S), MATCH_MAX_S) : Math.min(Math.max(res.ttl || 300, MIN_S), CLEAN_MAX_S);
  const entry = { threats: res.threats.slice(0, 5), expires: new Date(now + ttl * 1000).toISOString(), checked: urls.length };
  try { ctx.waitUntil(cache.put(ck, new Response(JSON.stringify(entry), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=' + ttl } }))); } catch (e) {}
  return itemOf(entry);
}
function itemOf(c) {
  const types = [...new Set(c.threats.flatMap(t => t.types))];
  return { id: 'signs.gsb', status: types.length ? 'fail' : 'pass', data: { types, urls: c.threats.map(t => t.url).slice(0, 3), expires: c.expires, checked: c.checked } };
}
