// node tests/unit.mjs  – pure-function tests (no network)
import assert from 'node:assert/strict';
import { analyzeHtml, analyzeCsp, analyzeHsts, analyzeHeaders, lookalike, detectLibs, extractTags, score, registrable, cmpVer, analyzePerf } from '../worker/analyze.js';
import { normalizeInput, isPublicV4, isPublicV6 } from '../worker/netguard.js';
let n = 0; const t = (name, fn) => { fn(); n++; console.log('PASS', name); };
const item = (r, id) => [...r.items.signs, ...r.items.content, ...r.items.tls].find(i => i.id === id);

t('seed phishing form with 12 numbered fields', () => {
  const html = '<form action="/x">' + Array.from({ length: 12 }, (_, i) => `<input name="word${i + 1}" type="text">`).join('') + '</form>';
  assert.equal(item(analyzeHtml(html, 'https://a.example/', true), 'signs.seed').status, 'fail');
});
t('seed field by placeholder (DE)', () => {
  const r = analyzeHtml('<textarea placeholder="Deine Wiederherstellungsphrase eingeben"></textarea>', 'https://a.example/', true);
  assert.equal(item(r, 'signs.seed').status, 'fail');
});
t('seed: text only mention is fine', () => {
  const r = analyzeHtml('<p>Never share your seed phrase.</p><input type="email" name="mail">', 'https://a.example/', true);
  const s = item(r, 'signs.seed'); assert.equal(s.status, 'pass'); assert.equal(s.data.level, 'text_only');
});
t('seed: mention + textarea is a warning', () => {
  assert.equal(item(analyzeHtml('<h1>Restore wallet: enter your recovery phrase</h1><textarea name="x"></textarea>', 'https://a.example/', true), 'signs.seed').status, 'warn');
});
t('browser-in-the-browser', () => {
  const html = '<div class="browser-window"><div class="url-bar">https://accounts.google.com/signin</div><input type="password"></div>';
  assert.equal(item(analyzeHtml(html, 'https://a.example/', true), 'signs.bitb').status, 'warn');
});
t('no false bitb on normal google link', () => {
  assert.equal(item(analyzeHtml('<a href="https://accounts.google.com">Login</a>', 'https://a.example/', true), 'signs.bitb').status, 'pass');
});
t('mixed content active vs passive', () => {
  assert.equal(item(analyzeHtml('<script src="http://cdn.x.com/a.js"></script>', 'https://a.example/', true), 'tls.mixed').status, 'fail');
  assert.equal(item(analyzeHtml('<img src="http://cdn.x.com/a.png">', 'https://a.example/', true), 'tls.mixed').status, 'warn');
  assert.equal(item(analyzeHtml('<img src="/a.png"><script src="//cdn.x.com/a.js"></script>', 'https://a.example/', true), 'tls.mixed').status, 'pass');
});
t('commented-out script ignored', () => {
  assert.equal(item(analyzeHtml('<!-- <script src="http://x.com/a.js"></script> -->', 'https://a.example/', true), 'tls.mixed').status, 'pass');
});
t('old jQuery = fail, new = pass', () => {
  const html = '<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>';
  const libs = detectLibs(html, extractTags(html)); assert.equal(libs[0].status, 'fail'); assert.equal(libs[0].version, '1.12.4');
  const h2 = '<script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>';
  assert.equal(detectLibs(h2, extractTags(h2))[0].status, 'pass');
});
t('bootstrap 4.1.0, angular 1.x, wp jquery ver', () => {
  const h = '<script src="https://stackpath.bootstrapcdn.com/bootstrap/4.1.0/js/bootstrap.min.js"></script><script src="/js/angular-1.6.9.min.js"></script><script src="/wp-includes/js/jquery/jquery.js?ver=1.12.4-wp"></script>';
  const l = detectLibs(h, extractTags(h)); const by = Object.fromEntries(l.map(x => [x.name, x]));
  assert.equal(by['Bootstrap'].status, 'warn'); assert.equal(by['AngularJS'].why, 'eol'); assert.equal(by['jQuery'].status, 'fail');
});
t('SRI missing counted', () => {
  const r = analyzeHtml('<script src="https://cdn.other.com/a.js"></script><script src="https://cdn.other.com/b.js" integrity="sha384-x"></script>', 'https://a.example/', true);
  const s = item(r, 'cnt.sri'); assert.equal(s.data.ext, 2); assert.equal(s.data.missing, 1);
});
t('form to http = fail, password on http page = fail', () => {
  assert.equal(item(analyzeHtml('<form action="http://a.example/login"><input type="text"></form>', 'https://a.example/', true), 'cnt.forms').status, 'fail');
  assert.equal(item(analyzeHtml('<form><input type="password"></form>', 'http://a.example/', false), 'signs.password').status, 'fail');
  assert.equal(item(analyzeHtml('<form action="https://collect.evil.example/p"><input type="password"></form>', 'https://a.example/', true), 'signs.password').status, 'warn');
});
t('CSP grading', () => {
  assert.equal(analyzeCsp(null).status, 'warn');
  assert.equal(analyzeCsp("default-src 'self'; script-src 'self' 'unsafe-inline'").status, 'warn');
  assert.equal(analyzeCsp("default-src 'self'; script-src 'self' 'nonce-abc' 'unsafe-inline' 'strict-dynamic'; object-src 'none'; base-uri 'none'").status, 'pass');
  assert.equal(analyzeCsp("default-src 'none'; script-src 'self'; base-uri 'none'").status, 'pass');
  assert.equal(analyzeCsp("script-src *").data.issues.includes('wildcard'), true);
});
t('HSTS', () => {
  assert.equal(analyzeHsts('max-age=31536000; includeSubDomains', true).status, 'pass');
  assert.equal(analyzeHsts('max-age=300', true).status, 'warn');
  assert.equal(analyzeHsts(null, true).status, 'warn');
});
t('headers: version disclosure + insecure cookie', () => {
  const h = new Headers({ server: 'Apache/2.4.41 (Ubuntu)', 'x-powered-by': 'PHP/7.2.1', 'set-cookie': 'sid=1; Path=/' });
  const it = analyzeHeaders(h, true); const by = Object.fromEntries(it.map(i => [i.id, i]));
  assert.equal(by['hdr.disclosure'].status, 'warn'); assert.equal(by['hdr.cookies'].status, 'warn');
});
t('look-alikes', () => {
  assert.equal(lookalike('kallubi-bsv-explorer.de').official, 'kallubi');
  assert.equal(lookalike('pay.kallubi-bsv-explorer.de').official, 'kallubi');
  assert.equal(lookalike('whatsonchian.com').matches[0].kind, 'typo');
  assert.equal(lookalike('xn--80ak6aa92e.com').matches[0].kind, 'homoglyph');
  assert.equal(lookalike('kallubi-wallet.com').matches[0].kind, 'contains');
  assert.equal(lookalike('kaIlubi-bsv-explorer.de').matches.length > 0, true);
  assert.equal(lookalike('metamask.io.secure-verify.example').matches[0].kind, 'subdomain');
  assert.equal(lookalike('pineapple.com').matches.length, 0);
  assert.equal(lookalike('heise.de').matches.length, 0);
});
t('registrable + version compare', () => {
  assert.equal(registrable('a.b.example.co.uk'), 'example.co.uk'); assert.equal(registrable('www.heise.de'), 'heise.de');
  assert.equal(cmpVer('3.4.1', '3.5.0'), -1); assert.equal(cmpVer('3.10.0', '3.5.0'), 1);
});
t('guard: normalise and reject', () => {
  assert.equal(normalizeInput(' Example.com/path#x ').href, 'https://example.com/path');
  for (const bad of ['127.0.0.1', 'http://[::1]', 'ftp://x.com', 'x.com:22', 'http://a:b@x.com', 'foo', 'x.local', 'a.internal', 'javascript:alert(1)', 'data:text/html,1'])
    assert.throws(() => normalizeInput(bad), undefined, bad);
  assert.throws(() => normalizeInput('check.kallubi-bsv-explorer.de', ['check.kallubi-bsv-explorer.de']));
});
t('IP classes', () => {
  for (const ip of ['10.1.2.3', '127.0.0.1', '169.254.169.254', '192.168.1.1', '100.64.0.1', '0.0.0.0', '172.31.255.255']) assert.equal(isPublicV4(ip), false, ip);
  for (const ip of ['1.1.1.1', '93.184.215.14', '172.32.0.1']) assert.equal(isPublicV4(ip), true, ip);
  for (const ip of ['::1', 'fe80::1', 'fd00::1', '::ffff:10.0.0.1', '2001:db8::1', '::']) assert.equal(isPublicV6(ip), false, ip);
  for (const ip of ['2606:4700:4700::1111', '::ffff:1.1.1.1']) assert.equal(isPublicV6(ip), ip === '2606:4700:4700::1111' ? true : true, ip);
});
t('score + verdict', () => {
  const cats = [{ id: 'signs', items: [{ id: 'signs.seed', status: 'fail' }] }, { id: 'tls', items: [{ id: 'tls.https', status: 'pass' }] }];
  assert.equal(score(cats).verdict, 'warn'); assert.equal(score(cats).grade, 'A');
  assert.equal(score([{ id: 'tls', items: [{ id: 'tls.https', status: 'fail' }] }]).grade, 'F');
});
t('compression: same Cloudflare zone is info (not measurable), elsewhere warn; real compression always pass', () => {
  const base = { ttfb: 100, bytes: 50 * 1024, truncated: false, redirects: 0, stats: { scripts: 1, styles: 1 }, cacheControl: '' };
  const c = o => analyzePerf({ ...base, ...o }).find(i => i.id === 'perf.compression');
  assert.equal(c({ encoding: null }).status, 'warn');
  assert.equal(c({ encoding: null, sameZone: true }).status, 'info'); assert.equal(c({ encoding: null, sameZone: true }).data.sameZone, true);
  assert.equal(c({ encoding: 'br', sameZone: true }).status, 'pass'); assert.equal(c({ encoding: 'gzip' }).status, 'pass');
});
console.log(`\n${n} unit tests passed`);
