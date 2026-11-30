// node tests/security.mjs – security tests with a mocked network (nothing leaves the box).
// SSRF (IP notations, redirects, DNS rebinding answers, IPv6), ReDoS, rate-limit buckets, Turnstile, Safe Browsing, kill switch.
import assert from 'node:assert/strict';
import { normalizeInput, isPublicV4, isPublicV6, visitorBucket } from '../worker/netguard.js';
import { fetchPage } from '../worker/net.js';
import { analyzeHtml } from '../worker/analyze.js';
import { safeBrowsingItem, sbUrls, parseDuration } from '../worker/safebrowsing.js';
import worker from '../worker/worker.js';

let n = 0, fails = 0;
const t = async (name, fn) => { try { await fn(); n++; console.log('PASS', name); } catch (e) { fails++; console.log('FAIL', name, '·', e.message); } };

/* ---- mocked network ---- */
let routes = []; const seen = [];
globalThis.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : input.url; seen.push({ url, init });
  for (const [re, fn] of routes) if (re.test(url)) return fn(url, init);
  throw new Error('unexpected fetch ' + url);
};
const store = new Map();
globalThis.caches = { default: { match: async k => { const v = store.get(k.url); return v && v.exp > Date.now() ? new Response(v.body) : undefined; },
  put: async (k, r) => { const cc = r.headers.get('Cache-Control') || ''; const s = +((/max-age=(\d+)/.exec(cc) || [])[1] || 0); store.set(k.url, { body: await r.text(), exp: Date.now() + s * 1000 }); } } };
const dns = map => [/cloudflare-dns\.com/, url => { const u = new URL(url); const name = u.searchParams.get('name'), type = u.searchParams.get('type');
  const e = map[name] || {}; if (e.fail === type) return new Response('err', { status: 502 });
  const ans = (e[type] || []).map(data => ({ type: type === 'A' ? 1 : 28, data }));
  return Response.json({ Status: e.nx ? 3 : 0, AD: false, Answer: ans }); }];
const redirect = (loc, code = 302) => new Response(null, { status: code, headers: { location: loc } });

/* ---- input notations ---- */
await t('SSRF: IP notations and internal names are refused before any request', () => {
  const bad = ['127.0.0.1', '2130706433', 'http://2130706433/', '0x7f.1', 'http://0x7f000001/', 'http://0177.0.0.1/', '127.1', 'http://127.0.0.1./',
    'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[0:0:0:0:0:ffff:7f00:1]/', 'http://[fe80::1%25eth0]/', 'http://①②⑦.0.0.1/', 'http://１２７.０.０.１/',
    'localhost', 'localhost.', 'LOCALHOST', 'x.localhost', 'router.local', 'a.internal', 'fritz.box.home.arpa', 'svc.cluster.local', 'metadata.google.internal',
    'http://169.254.169.254/latest/meta-data/', 'x.com:8080', 'https://x.com:8443', 'http://u:p@x.com', 'http://x.com@127.0.0.1/', 'file:///etc/passwd', 'gopher://x.com',
    'javascript:alert(1)', 'data:text/html,1', 'x'.repeat(2100) + '.com', 'http://exa mple.com', 'http://0/', 'http://[::]/'];
  for (const b of bad) assert.throws(() => normalizeInput(b, ['check.kallubi-bsv-explorer.de']), undefined, b);
  assert.throws(() => normalizeInput('CHECK.Kallubi-BSV-Explorer.de.', ['check.kallubi-bsv-explorer.de']), undefined, 'self');
  assert.equal(normalizeInput('http://x.com\\@127.0.0.1/').hostname, 'x.com');   // backslash = slash in WHATWG URLs: host stays x.com
  assert.equal(normalizeInput('Example.COM./a?b=1#frag').href, 'https://example.com./a?b=1');
});
await t('SSRF: private, mapped and tunnel IPv6 ranges are not public', () => {
  for (const ip of ['::1', '::', 'fe80::1', 'fd12::1', 'fc00::1', 'ff02::1', '::ffff:10.0.0.1', '::ffff:7f00:1', '64:ff9b::a00:1', '2002:a00:1::1', '2001::1', '2001:db8::1', '100::1'])
    assert.equal(isPublicV6(ip), false, ip);
  for (const ip of ['100.64.1.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '192.0.0.8', '0.1.2.3']) assert.equal(isPublicV4(ip), false, ip);
  assert.equal(isPublicV6('2a00:1450:4001:80b::200e'), true);
});
await t('SSRF: redirect to an IP / port / scheme / credentials is refused', async () => {
  for (const [loc, code] of [['http://127.0.0.1/', 'ip_not_allowed'], ['http://[::1]/', 'ip_not_allowed'], ['http://2130706433/', 'ip_not_allowed'], ['http://evil.example.com:8080/', 'bad_redirect'],
    ['ftp://evil.example.com/', 'bad_redirect'], ['http://a:b@evil.example.com/', 'bad_redirect'], ['http://intranet.local/', 'host_not_public'], ['//169.254.169.254/x', 'ip_not_allowed']]) {
    routes = [dns({ 'start.example.com': { A: ['93.184.215.14'] }, 'evil.example.com': { A: ['93.184.215.15'] } }), [/start\.example\.com/, () => redirect(loc)]];
    await assert.rejects(fetchPage(new URL('https://start.example.com/')), e => e.code === code, loc);
  }
});
await t('SSRF: DNS answers with private addresses (rebinding style) are refused, also after a redirect', async () => {
  routes = [dns({ 'start.example.com': { A: ['93.184.215.14'] }, 'rebind.example.com': { A: ['93.184.215.20', '10.0.0.5'] } }), [/start\.example\.com/, () => redirect('https://rebind.example.com/')], [/rebind/, () => new Response('should not load')]];
  await assert.rejects(fetchPage(new URL('https://start.example.com/')), e => e.code === 'host_not_public');
  assert.ok(!seen.some(s => /^https:\/\/rebind/.test(s.url)), 'page of rebinding host was requested');
  routes = [dns({ 'v6.example.com': { A: ['93.184.215.14'], AAAA: ['fd00::5'] } }), [/v6\.example/, () => new Response('x')]];
  await assert.rejects(fetchPage(new URL('https://v6.example.com/')), e => e.code === 'host_not_public');
  routes = [dns({ 'cname.example.com': { A: ['127.0.0.1'] } }), [/cname/, () => new Response('x')]];
  await assert.rejects(fetchPage(new URL('https://cname.example.com/')), e => e.code === 'host_not_public');
});
await t('SSRF: if one address family cannot be checked, the check stops (fail closed)', async () => {
  routes = [dns({ 'half.example.com': { A: ['93.184.215.14'], fail: 'AAAA' } }), [/half\.example/, () => new Response('x')]];
  await assert.rejects(fetchPage(new URL('https://half.example.com/')), e => e.code === 'dns_failed');
});
await t('SSRF: redirect loop stops after 5 hops, body capped at 1.5 MB', async () => {
  let i = 0; routes = [dns({ 'loop.example.com': { A: ['93.184.215.14'] } }), [/loop\.example/, () => redirect('https://loop.example.com/' + (++i))]];
  await assert.rejects(fetchPage(new URL('https://loop.example.com/')), e => e.code === 'too_many_redirects');
  routes = [dns({ 'big.example.com': { A: ['93.184.215.14'] } }), [/big\.example/, () => new Response(new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(65536)); } }))]];
  const r = await fetchPage(new URL('https://big.example.com/')); assert.equal(r.body.truncated, true); assert.ok(r.body.text.length <= 1536 * 1024);
});
await t('ReDoS: hostile 1.5 MB pages are analysed in linear time (< 1.5 s each)', () => {
  const N = 1536 * 1024;
  const cases = { unclosedScript: '<script '.repeat(N / 8), unclosedComment: '<!--'.repeat(N / 4), unclosedTitle: '<title>'.repeat(N / 7), manyClass: '<div class="'.repeat(N / 12),
    lt: '<'.repeat(N), quotes: '<a x="'.repeat(N / 6), banners: '/*!'.repeat(N / 3), scripts: '<script>'.repeat(N / 8), mixed: '<input name="word1" class="url-bar '.repeat(N / 36) };
  for (const [k, v] of Object.entries(cases)) { const s = Date.now(); analyzeHtml(v, 'https://a.example/', true); const ms = Date.now() - s; assert.ok(ms < 1500, k + ' took ' + ms + ' ms'); }
});
await t('parser still finds hidden tricks (svg/script blocks, comments, BitB class)', () => {
  const r = analyzeHtml('<!-- <input name="seed"> --><svg><text>x</text></svg><div class="win url-bar">https://accounts.google.com/x</div><input type="password"><title>T</title>', 'https://a.example/', true);
  const it = id => r.items.signs.find(i => i.id === id);
  assert.equal(it('signs.bitb').status, 'warn'); assert.equal(it('signs.seed').status, 'pass'); assert.equal(r.title, 'T');
});
await t('rate limit: IPv6 visitors share one bucket per /64', () => {
  assert.equal(visitorBucket('2a02:810a:1:2:aaaa::1'), visitorBucket('2a02:810a:1:2:ffff:ffff:ffff:ffff'));
  assert.notEqual(visitorBucket('2a02:810a:1:2::1'), visitorBucket('2a02:810a:1:3::1'));
  assert.notEqual(visitorBucket('1.2.3.4'), visitorBucket('1.2.3.5'));
});

/* ---- Safe Browsing ---- */
const ctx = { waitUntil: p => p };
const sha = async s => s.length + ':' + [...s].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
await t('Safe Browsing: only origin+path is sent, key only in a header', async () => {
  assert.deepEqual(sbUrls(['https://a.example/p?token=SECRET#x', 'https://a.example/p?other=1', 'ftp://x']), ['https://a.example/p']);
  assert.equal(parseDuration('300.5s'), 300); assert.equal(parseDuration('bad'), 0);
  seen.length = 0; store.clear();
  routes = [[/safebrowsing\.googleapis\.com\/v5/, () => Response.json({ cacheDuration: '300s' })]];
  const it = await safeBrowsingItem(['https://a.example/p?token=SECRET'], { GOOGLE_SAFE_BROWSING_KEY: 'TESTKEY123' }, ctx, sha);
  assert.equal(it.status, 'pass');
  const call = seen.find(s => /safebrowsing/.test(s.url));
  assert.ok(!/TESTKEY123/.test(call.url) && !/SECRET/.test(call.url), 'key or token in URL');
  assert.equal(new Headers(call.init.headers).get('x-goog-api-key'), 'TESTKEY123'); assert.ok(/alt=json/.test(call.url));
});
await t('Safe Browsing: match -> fail with types and expiry; cached, not asked again', async () => {
  store.clear(); seen.length = 0;
  routes = [[/v5\/urls:search/, () => Response.json({ threats: [{ url: 'https://bad.example/', threatTypes: ['SOCIAL_ENGINEERING', 'EVIL<script>'] }], cacheDuration: '300s' })]];
  const env = { GOOGLE_SAFE_BROWSING_KEY: 'k' };
  const a = await safeBrowsingItem(['https://bad.example/'], env, ctx, sha);
  assert.equal(a.status, 'fail'); assert.deepEqual(a.data.types, ['SOCIAL_ENGINEERING']); assert.ok(Date.parse(a.data.expires) > Date.now() + 250000);
  await new Promise(r => setTimeout(r, 20));   // cache.put runs in waitUntil
  const b = await safeBrowsingItem(['https://bad.example/'], env, ctx, sha);
  assert.equal(b.status, 'fail'); assert.equal(seen.filter(s => /safebrowsing/.test(s.url)).length, 1, 'asked Google twice inside cacheDuration');
});
await t('Safe Browsing: v4 fallback, missing key, quota and outage never block', async () => {
  store.clear();
  routes = [[/v5\//, () => new Response('nf', { status: 404 })], [/v4\/threatMatches:find/, (u, i) => { const b = JSON.parse(i.body); assert.equal(b.threatInfo.threatEntries[0].url, 'https://mal.example/');
    return Response.json({ matches: [{ threatType: 'MALWARE', threat: { url: 'https://mal.example/' }, cacheDuration: '600s' }] }); }]];
  const v4 = await safeBrowsingItem(['https://mal.example/'], { GOOGLE_SAFE_BROWSING_KEY: 'k' }, ctx, sha); assert.equal(v4.status, 'fail'); assert.deepEqual(v4.data.types, ['MALWARE']);
  assert.equal((await safeBrowsingItem(['https://x.example/'], {}, ctx, sha)).data.unavailable, 'not_configured');
  store.clear(); routes = [[/safebrowsing/, () => new Response('q', { status: 429 })]];
  assert.equal((await safeBrowsingItem(['https://x.example/'], { GOOGLE_SAFE_BROWSING_KEY: 'k' }, ctx, sha)).data.unavailable, 'quota');
  store.clear(); routes = [[/safebrowsing/, () => { throw new Error('down'); }]];
  assert.equal((await safeBrowsingItem(['https://x.example/'], { GOOGLE_SAFE_BROWSING_KEY: 'k' }, ctx, sha)).data.unavailable, 'service');
  store.clear(); routes = [[/safebrowsing/, () => new Response('bad key', { status: 400 })]];
  assert.equal((await safeBrowsingItem(['https://x.example/'], { GOOGLE_SAFE_BROWSING_KEY: 'k' }, ctx, sha)).data.unavailable, 'key');
});
await t('Safe Browsing: test endpoint override only works for 127.0.0.1', async () => {
  store.clear(); seen.length = 0; routes = [[/safebrowsing\.googleapis\.com/, () => Response.json({})], [/evil/, () => Response.json({})]];
  await safeBrowsingItem(['https://x.example/'], { GOOGLE_SAFE_BROWSING_KEY: 'k', GSB_TEST_ENDPOINT: 'https://evil.example' }, ctx, sha);
  assert.ok(seen.every(s => !/evil/.test(s.url)));
});

/* ---- Worker: Turnstile, kill switch, origin, headers ---- */
const W = (path, init, env) => worker.fetch(new Request('https://check.kallubi-bsv-explorer.de' + path, init), Object.assign({ CHECK_ENABLED: '1', OWN_HOSTS: 'check.kallubi-bsv-explorer.de' }, env || {}), ctx);
const post = (body, h) => ({ method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json', Origin: 'https://check.kallubi-bsv-explorer.de', 'CF-Connecting-IP': '203.0.113.9' }, h || {}), body: JSON.stringify(body) });
const TS = { TURNSTILE_SITEKEY: 'site', TURNSTILE_SECRET: 'sec', TURNSTILE_HOSTNAME: 'check.kallubi-bsv-explorer.de', REQUIRE_TURNSTILE: '1' };
await t('Turnstile: missing token 403, foreign hostname/action 403, outage fails closed', async () => {
  assert.equal((await (await W('/api/check', post({ url: 'example.com' }), TS)).json()).error, 'turnstile_required');
  routes = [[/siteverify/, () => Response.json({ success: true, hostname: 'phish.example', action: 'site-check' })]];
  assert.equal((await (await W('/api/check', post({ url: 'example.com', ts: 'tok' }), TS)).json()).error, 'turnstile_failed');
  routes = [[/siteverify/, () => Response.json({ success: true, hostname: 'check.kallubi-bsv-explorer.de', action: 'other' })]];
  assert.equal((await (await W('/api/check', post({ url: 'example.com', ts: 'tok' }), TS)).json()).error, 'turnstile_failed');
  routes = [[/siteverify/, () => { throw new Error('down'); }]];
  assert.equal((await (await W('/api/check', post({ url: 'example.com', ts: 'tok' }), TS)).json()).error, 'turnstile_failed');
  seen.length = 0; routes = [[/siteverify/, () => Response.json({ success: true, hostname: 'check.kallubi-bsv-explorer.de', action: 'site-check' })]];
  await W('/api/check', post({ url: 'example.com', ts: 'tok' }), TS);   // passes Turnstile, then fails on the (unmocked) network: fine
  const fd = seen.find(s => /siteverify/.test(s.url)).init.body; assert.equal(fd.get('remoteip'), '203.0.113.9'); assert.ok(fd.get('idempotency_key'));
});
await t('kill switch + fail closed without Turnstile secret in production', async () => {
  assert.equal((await W('/api/check', post({ url: 'example.com' }), { CHECK_ENABLED: '0' })).status, 503);
  assert.equal((await W('/api/check', post({ url: 'example.com' }), { CHECK_ENABLED: undefined })).status, 503);
  assert.equal((await W('/api/check', post({ url: 'example.com' }), { REQUIRE_TURNSTILE: '1', TURNSTILE_SITEKEY: 'site' })).status, 503);
  const st = await (await W('/api/status', { headers: { 'CF-Connecting-IP': '1.2.3.4' } }, { REQUIRE_TURNSTILE: '1' })).json();
  assert.equal(st.enabled, false); assert.equal('GOOGLE_SAFE_BROWSING_KEY' in st, false);
  const st2 = await (await W('/api/status', {}, { GOOGLE_SAFE_BROWSING_KEY: 'SECRETKEY' })).text(); assert.ok(!/SECRETKEY/.test(st2), 'key leaked in status');
});
await t('API: foreign origin, wrong method/type, huge body, header injection in /check redirect', async () => {
  assert.equal((await W('/api/check', post({ url: 'x.com' }, { Origin: 'https://evil.example' }))).status, 403);
  assert.equal((await W('/api/check', post({ url: 'x.com' }, { 'Sec-Fetch-Site': 'cross-site', Origin: '' }))).status, 403);
  assert.equal((await W('/api/check', { method: 'GET' })).status, 405);
  assert.equal((await W('/api/check', post({ url: 'x.com' }, { 'Content-Type': 'text/plain' }))).status, 415);
  assert.equal((await W('/api/check', post({ url: 'x'.repeat(5000) }))).status, 413);
  const r = await W('/check?a=%0d%0aSet-Cookie:x=1', { method: 'GET' });
  assert.equal(r.status, 301); assert.ok(!/[\r\n]/.test(r.headers.get('location')) && r.headers.get('location').startsWith('/?')); assert.equal(r.headers.get('set-cookie'), null);
  const j = await W('/api/status', {}); for (const h of ['x-content-type-options', 'strict-transport-security', 'content-security-policy', 'x-frame-options']) assert.ok(j.headers.get(h), h);
  assert.equal(j.headers.get('cache-control'), 'no-store');
});
console.log(`\n${n} security tests passed, ${fails} failed`);
process.exit(fails ? 1 : 0);
