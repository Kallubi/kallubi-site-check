// CERT Polska warning list: parsing, matching, caching, failure handling, privacy (node, mocked network)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { prepareList, inSorted, candidates, certItem, CERT_URL, _resetForTests } from '../worker/warnlist.js';
const CERT_FILE = process.env.CERT_FILE || '/tmp/cert.txt', TOP_FILE = process.env.TOP_FILE || '/tmp/top-1m.csv';   // optional real-data test (Tranco top-1m.csv)
let n = 0; const t = async (name, fn) => { await fn(); n++; console.log('PASS', name); };
const filler = Array.from({ length: 150 }, (_, i) => `f${String(i).padStart(3, '0')}.invalid`);
const LIST = [...filler, 'bad.example.com', 'phish.co.uk', 'x.github.io'].sort().join('\n') + '\n';
const store = new Map(); const calls = [];
globalThis.caches = { default: {
  match: async k => { const v = store.get(k.url); return v ? new Response(v.body, { headers: v.headers }) : undefined; },
  put: async (k, r) => { store.set(k.url, { body: await r.text(), headers: Object.fromEntries(r.headers) }); } } };
let mode = 'ok';
globalThis.fetch = async (u, init) => {
  calls.push({ url: String(u), init });
  if (mode === 'down') throw new Error('net');
  if (mode === '503') return new Response('x', { status: 503 });
  if (mode === '304') return new Response(null, { status: 304 });
  if (mode === 'tiny') return new Response('a.com\nb.com\n');
  return new Response(mode === 'big' ? LIST : LIST, { headers: { ETag: '"e1"' } });
};
const env = { CERTPL_TEST_URL: 'http://127.0.0.1:18860/list.txt' };
const ctx = { p: [], waitUntil(x) { this.p.push(x); } };

await t('real CERT list parses on the fast path, every entry found, top 10k sites not listed', async () => {
  if (!fs.existsSync(CERT_FILE)) { console.log('  (skipped: set CERT_FILE to a downloaded domains.txt)'); return; }
  const raw = fs.readFileSync(CERT_FILE, 'utf8'); const p = prepareList(raw);
  assert.ok(p.count > 100000);
  const lines = raw.split('\n').filter(Boolean); for (let i = 0; i < lines.length; i += 97) assert.ok(inSorted(p.text, lines[i]), lines[i]);
  if (fs.existsSync(TOP_FILE)) {
    const top = fs.readFileSync(TOP_FILE, 'utf8').split('\n').slice(0, 10000).map(l => (l.split(',')[1] || '').trim()).filter(Boolean);
    const hits = top.filter(d => [...candidates(d), ...candidates('www.' + d)].some(c => inSorted(p.text, c)));
    assert.deepEqual(hits, [], 'false positives on top sites');
  }
});
await t('well-known sites never match (exact + parent rule)', async () => {
  const p = prepareList(LIST);
  for (const h of ['google.com', 'www.google.com', 'example.com', 'kallubi-bsv-explorer.de', 'whatsonchain.com', 'github.io', 'co.uk', 'com'])
    assert.equal(candidates(h).some(c => inSorted(p.text, c)), false, h);
});
await t('entry covers its subdomains, never its parent', async () => {
  const p = prepareList(LIST); const m = h => candidates(h).some(c => inSorted(p.text, c));
  assert.ok(m('bad.example.com')); assert.ok(m('login.bad.example.com')); assert.ok(!m('example.com')); assert.ok(!m('good.example.com'));
  assert.ok(m('a.phish.co.uk')); assert.ok(!m('other.co.uk'));
  assert.ok(m('x.github.io')); assert.ok(!m('y.github.io'));
});
await t('candidates stop at the registrable domain; junk gives none', async () => {
  assert.deepEqual(candidates('a.b.example.co.uk'), ['a.b.example.co.uk', 'b.example.co.uk', 'example.co.uk']);
  assert.deepEqual(candidates('user.github.io'), ['user.github.io']);
  assert.deepEqual(candidates('Login.Example.COM.'), ['login.example.com', 'example.com']);
  assert.deepEqual(candidates('bad host'), []); assert.deepEqual(candidates(''), []);
});
await t('unsorted / messy list is cleaned and sorted; too small list rejected', async () => {
  const p = prepareList('# c\r\nZ.example.com\r\n\r\na.example.com.\n' + filler.join('\n'));
  assert.ok(inSorted(p.text, 'z.example.com')); assert.ok(inSorted(p.text, 'a.example.com')); assert.ok(!p.text.includes('#'));
  assert.equal(prepareList('a.com\nb.com'), null); assert.equal(prepareList(''), null);
});
await t('binary search agrees with a Set on random probes', async () => {
  const p = prepareList(LIST); const set = new Set(LIST.split('\n').filter(Boolean));
  for (const d of [...set, 'a.invalid', 'zzz.invalid', 'f0005.invalid', 'f149.invalid', 'f150.invalid', '0.com', 'bad.example.co'])
    assert.equal(inSorted(p.text, d), set.has(d), d);
});
await t('match -> fail with hits; list is downloaded, the checked host is never sent', async () => {
  _resetForTests(); store.clear(); calls.length = 0; mode = 'ok';
  const it = await certItem(['login.bad.example.com', 'www.wikipedia.org'], env, ctx);
  assert.equal(it.status, 'fail'); assert.deepEqual(it.data.hits, [{ host: 'login.bad.example.com', entry: 'bad.example.com' }]);
  assert.equal(calls.length, 1); assert.equal(calls[0].url, env.CERTPL_TEST_URL);
  for (const c of calls) assert.ok(!JSON.stringify(c).includes('bad.example.com') && !JSON.stringify(c).includes('wikipedia'));
});
await t('second check within 15 min uses memory, no new download', async () => {
  calls.length = 0; const it = await certItem(['example.org'], env, ctx); assert.equal(it.status, 'pass'); assert.equal(calls.length, 0);
});
await t('list down and no copy -> info "not available" (check never blocked)', async () => {
  _resetForTests(); store.clear(); mode = 'down';
  const it = await certItem(['bad.example.com'], env, ctx); assert.equal(it.status, 'info'); assert.equal(it.data.unavailable, true);
  mode = '503'; _resetForTests(); assert.equal((await certItem(['bad.example.com'], env, ctx)).status, 'info');
  mode = 'tiny'; _resetForTests(); assert.equal((await certItem(['bad.example.com'], env, ctx)).status, 'info');
});
await t('copy from Cache API is used after an isolate restart; older than 24 h is not', async () => {
  _resetForTests(); store.clear(); mode = 'ok'; await certItem(['x.invalid'], env, ctx); await Promise.all(ctx.p);
  _resetForTests(); mode = 'down'; calls.length = 0;
  assert.equal((await certItem(['bad.example.com'], env, ctx)).status, 'fail');
  const k = [...store.keys()][0]; store.get(k).headers['x-fetched-at'] = String(Date.now() - 25 * 3600 * 1000);
  _resetForTests(); assert.equal((await certItem(['bad.example.com'], env, ctx)).status, 'info');
});
await t('stale copy (>15 min) is still used while refreshing in the background; 304 keeps it', async () => {
  _resetForTests(); store.clear(); mode = 'ok'; await certItem(['x.invalid'], env, ctx); await Promise.all(ctx.p);
  const k = [...store.keys()][0]; store.get(k).headers['x-fetched-at'] = String(Date.now() - 20 * 60 * 1000);
  _resetForTests(); mode = '304'; calls.length = 0; ctx.p = [];
  assert.equal((await certItem(['bad.example.com'], env, ctx)).status, 'fail');
  await Promise.all(ctx.p); assert.equal(calls.length, 1); assert.equal(calls[0].init.headers['If-None-Match'], '"e1"');
});
await t('test URL only honoured for 127.0.0.1; otherwise the official list URL', async () => {
  _resetForTests(); store.clear(); mode = 'ok'; calls.length = 0;
  await certItem(['x.invalid'], { CERTPL_TEST_URL: 'https://evil.example/list.txt' }, ctx);
  assert.equal(calls[0].url, CERT_URL);
  assert.equal(calls[0].init.redirect, 'manual');
});
await t('CERTPL_ENABLED=0 switches the item off', async () => { assert.equal(await certItem(['bad.example.com'], { CERTPL_ENABLED: '0' }, ctx), null); });
console.log(`\n${n} warning-list tests passed`);
