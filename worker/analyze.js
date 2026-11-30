/* Kallubi Site Check · pure analysis functions (no network). Unit-tested in tests/unit.mjs.
   Every item: { id, status: 'pass'|'warn'|'fail'|'info', data } – texts live in the page (EN/DE). */
import { toUnicodeHost } from './punycode.js';

/* ---------- small helpers ---------- */
export function cmpVer(a, b) {
  const pa = String(a).split(/[.-]/).map(x => parseInt(x, 10) || 0), pb = String(b).split(/[.-]/).map(x => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d < 0 ? -1 : 1; }
  return 0;
}
const TWO_LEVEL = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'ne.jp', 'or.jp',
  'com.br', 'com.cn', 'com.tw', 'com.hk', 'co.in', 'co.za', 'com.mx', 'com.ar', 'com.tr', 'co.kr', 'or.at', 'co.at', 'gv.at', 'com.sg', 'com.my', 'co.il',
  'com.ua', 'com.pl', 'co.id', 'com.ph', 'com.vn', 'github.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'herokuapp.com', 'web.app',
  'firebaseapp.com', 'blogspot.com', 'wordpress.com', 'azurewebsites.net', 'cloudfront.net', 'appspot.com', 'glitch.me', 'repl.co', 'onrender.com', 'fly.dev']);
/* Registrable domain (approximation of the Public Suffix List for the common cases). */
export function registrable(host) {
  const l = host.toLowerCase().replace(/\.$/, '').split('.');
  if (l.length <= 2) return l.join('.');
  const last2 = l.slice(-2).join('.');
  return TWO_LEVEL.has(last2) ? l.slice(-3).join('.') : last2;
}
export function isFreeHosting(host) {
  const l = host.toLowerCase().split('.'); return l.length >= 3 && TWO_LEVEL.has(l.slice(-2).join('.')) && !/\.(uk|au|nz|jp|br|cn|tw|hk|in|za|mx|ar|tr|kr|at|sg|my|il|ua|pl|id|ph|vn)$/.test(host);
}
/* optimal string alignment distance (Levenshtein + adjacent swaps) */
function dist(a, b) {
  const m = a.length, n = b.length; if (!m) return n; if (!n) return m;
  const d = Array.from({ length: m + 1 }, (_, i) => { const r = new Array(n + 1).fill(0); r[0] = i; return r; });
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) {
    const c = a[i - 1] === b[j - 1] ? 0 : 1;
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c);
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[m][n];
}

/* ---------- look-alike domains ---------- */
export const BRANDS = [
  ['kallubi', ['kallubi-bsv-explorer.de', 'kallubi.de', 'kallubi.com']],
  ['whatsonchain', ['whatsonchain.com']], ['handcash', ['handcash.io', 'handcash.app']], ['centbee', ['centbee.com']],
  ['bsvblockchain', ['bsvblockchain.org', 'bsvblockchain.com']], ['gorillapool', ['gorillapool.io']], ['electrumsv', ['electrumsv.io']],
  ['relysia', ['relysia.com']], ['metamask', ['metamask.io']], ['ledger', ['ledger.com']],
  ['trezor', ['trezor.io']], ['binance', ['binance.com']], ['coinbase', ['coinbase.com']], ['kraken', ['kraken.com']],
  ['bitfinex', ['bitfinex.com']], ['exodus', ['exodus.com']], ['trustwallet', ['trustwallet.com']],
  ['phantom', ['phantom.app', 'phantom.com']], ['electrum', ['electrum.org']], ['paypal', ['paypal.com', 'paypal.de']],
  ['google', ['google.com', 'google.de']], ['apple', ['apple.com', 'apple.de']], ['microsoft', ['microsoft.com']], ['amazon', ['amazon.com', 'amazon.de']],
  ['sparkasse', ['sparkasse.de']], ['commerzbank', ['commerzbank.de']], ['deutsche-bank', ['deutsche-bank.de', 'db.com']],
  ['changenow', ['changenow.io']], ['uniswap', ['uniswap.org']], ['opensea', ['opensea.io']], ['okx', ['okx.com']], ['bybit', ['bybit.com']],
];
const CONFUSABLE = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h', 'ӏ': 'l', 'ո': 'n',
  'ѕ': 's', 'ԛ': 'q', 'ԝ': 'w', 'ν': 'v', 'κ': 'k', 'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'τ': 't', 'ρ': 'p', 'υ': 'u', 'ı': 'i', 'ł': 'l',
  'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'å': 'a', 'ã': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
  'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o', 'õ': 'o', 'ø': 'o', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ç': 'c', 'ñ': 'n', 'ß': 'ss' };
function skeleton(s) {
  let t = ''; for (const ch of s.toLowerCase()) t += CONFUSABLE[ch] || ch;
  return t.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1i]/g, 'l').replace(/3/g, 'e').replace(/5/g, 's');
}
const GENERIC = new Set(['ledger', 'phantom', 'exodus', 'apple', 'kraken', 'electrum', 'amazon', 'google']);
export function lookalike(host) {
  const h = host.toLowerCase();
  const reg = registrable(h);
  const uni = toUnicodeHost(h);
  const regUni = toUnicodeHost(reg);
  const officialOf = BRANDS.find(([, ds]) => ds.some(d => h === d || h.endsWith('.' + d)));
  const out = { punycode: /(^|\.)xn--/.test(h), unicode: uni !== h ? uni : null, matches: [] };
  if (officialOf) return Object.assign(out, { official: officialOf[0] });
  const label = regUni.split('.')[0];
  const sk = skeleton(label).replace(/[^a-z0-9-]/g, '');
  const skFlat = sk.replace(/-/g, '');
  const tokens = [skFlat, ...sk.split('-').filter(x => x.length >= 4)];
  // full host minus registrable, e.g. "metamask.io.login" in "metamask.io.login.example.com"
  const subPart = skeleton(uni.slice(0, Math.max(0, uni.length - regUni.length - 1)));
  for (const [brand, ds] of BRANDS) {
    const b = skeleton(brand).replace(/-/g, '');
    if (b.length < 4) continue;
    const offLabels = ds.map(d => skeleton(d.split('.')[0]).replace(/-/g, ''));
    const ascii = /^[\x00-\x7f]*$/.test(label);
    if ((skFlat === b || offLabels.includes(skFlat)) && GENERIC.has(brand) && ascii && label.replace(/-/g, '') !== brand.replace(/-/g, '')) continue;
    if (skFlat === b || offLabels.includes(skFlat)) { out.matches.push({ brand, kind: label.replace(/-/g, '') === brand.replace(/-/g, '') || ds.some(d => d.split('.')[0] === label) ? 'other_tld' : 'homoglyph', official: ds[0] }); continue; }
    const near = tokens.some(tk => { const d = dist(tk, b); return (b.length >= 6 && d === 1) || (b.length >= 9 && d === 2); })
      || offLabels.some(ol => ol.length >= 9 && dist(skFlat, ol) <= 2);
    if (near) { out.matches.push({ brand, kind: 'typo', official: ds[0] }); continue; }
    if (!GENERIC.has(brand) && b.length >= 5 && new RegExp('(^|-)' + b + '|' + b + '(-|$)').test(sk)) { out.matches.push({ brand, kind: 'contains', official: ds[0] }); continue; }
    if (b.length >= 5 && subPart && new RegExp('(^|[.-])' + b + '([.-]|$)').test(subPart)) out.matches.push({ brand, kind: 'subdomain', official: ds[0] });
  }
  return out;
}

/* ---------- headers ---------- */
export function parseCsp(v) {
  const map = {};
  for (const part of String(v || '').split(';')) {
    const t = part.trim().split(/\s+/); if (!t[0]) continue;
    const k = t[0].toLowerCase(); if (!(k in map)) map[k] = t.slice(1);
  }
  return map;
}
export function analyzeCsp(csp, reportOnly) {
  if (!csp) return { id: 'hdr.csp', status: 'warn', data: { missing: true, reportOnly: !!reportOnly } };
  const m = parseCsp(csp);
  const script = m['script-src'] || m['default-src'];
  const issues = [];
  if (!script) issues.push('no_script_src');
  else {
    const low = script.map(s => s.toLowerCase());
    const hasNonceOrHash = low.some(s => /^'(nonce-|sha256-|sha384-|sha512-)/.test(s));
    const strictDyn = low.includes("'strict-dynamic'");
    if (low.includes("'unsafe-inline'") && !hasNonceOrHash) issues.push('unsafe_inline');
    if (low.includes("'unsafe-eval'")) issues.push('unsafe_eval');
    if (!strictDyn && low.some(s => s === '*' || s === 'https:' || s === 'http:' || s === 'data:')) issues.push('wildcard');
  }
  if (!m['object-src'] && !(m['default-src'] || []).map(s => s.toLowerCase()).includes("'none'")) issues.push('no_object_src');
  if (!m['base-uri']) issues.push('no_base_uri');
  const serious = issues.filter(i => i === 'unsafe_inline' || i === 'unsafe_eval' || i === 'wildcard' || i === 'no_script_src');
  return { id: 'hdr.csp', status: serious.length ? 'warn' : 'pass', data: { issues, frameAncestors: !!m['frame-ancestors'] } };
}
export function analyzeHsts(v, https) {
  if (!https) return { id: 'tls.hsts', status: 'info', data: { noHttps: true } };
  if (!v) return { id: 'tls.hsts', status: 'warn', data: { missing: true } };
  const ma = /max-age\s*=\s*"?(\d+)/i.exec(v); const maxAge = ma ? parseInt(ma[1], 10) : 0;
  const days = Math.round(maxAge / 86400);
  const sub = /includesubdomains/i.test(v), pre = /preload/i.test(v);
  return { id: 'tls.hsts', status: maxAge >= 15552000 ? 'pass' : 'warn', data: { days, includeSubDomains: sub, preload: pre } };
}
export function analyzeHeaders(h, https) {
  const g = k => h.get(k);
  const items = [];
  const csp = g('content-security-policy'), cspRo = g('content-security-policy-report-only');
  items.push(analyzeCsp(csp, !csp && !!cspRo));
  const xfo = (g('x-frame-options') || '').toUpperCase().slice(0, 60);
  const fa = csp ? parseCsp(csp)['frame-ancestors'] : null;
  items.push({ id: 'hdr.frame', status: (fa || /DENY|SAMEORIGIN/.test(xfo)) ? 'pass' : 'warn', data: { xfo: xfo || null, frameAncestors: fa ? fa.join(' ').slice(0, 200) : null } });
  items.push({ id: 'hdr.xcto', status: /nosniff/i.test(g('x-content-type-options') || '') ? 'pass' : 'warn', data: {} });
  const rp = g('referrer-policy');
  items.push({ id: 'hdr.referrer', status: rp ? (/unsafe-url/i.test(rp) ? 'warn' : 'pass') : 'info', data: { value: rp ? rp.slice(0, 80) : null } });
  const pp = g('permissions-policy');
  items.push({ id: 'hdr.permissions', status: pp ? 'pass' : 'info', data: {} });
  const server = g('server'), xpb = g('x-powered-by'), aspnet = g('x-aspnet-version') || g('x-aspnetmvc-version');
  const leaks = [];
  if (server && /\d/.test(server)) leaks.push('Server: ' + server.slice(0, 60));
  if (xpb) leaks.push('X-Powered-By: ' + xpb.slice(0, 60));
  if (aspnet) leaks.push('X-AspNet-Version: ' + aspnet.slice(0, 30));
  items.push({ id: 'hdr.disclosure', status: leaks.some(l => /\d/.test(l)) ? 'warn' : (leaks.length ? 'info' : 'pass'), data: { leaks } });
  const cookies = typeof h.getSetCookie === 'function' ? h.getSetCookie() : (g('set-cookie') ? [g('set-cookie')] : []);
  if (!cookies.length) items.push({ id: 'hdr.cookies', status: 'info', data: { count: 0 } });
  else {
    const bad = [];
    for (const c of cookies.slice(0, 30)) {
      const name = c.split('=')[0].trim().slice(0, 40); const low = c.toLowerCase(); const miss = [];
      if (https && !/;\s*secure/.test(low)) miss.push('Secure');
      if (!/;\s*httponly/.test(low)) miss.push('HttpOnly');
      if (!/;\s*samesite=/.test(low)) miss.push('SameSite');
      if (miss.length) bad.push({ name, miss });
    }
    const insecure = bad.some(b => b.miss.includes('Secure'));
    items.push({ id: 'hdr.cookies', status: insecure ? 'warn' : bad.length ? 'info' : 'pass', data: { count: cookies.length, bad: bad.slice(0, 6) } });
  }
  return items;
}

/* ---------- HTML ----------
   All HTML parsing is linear-time (indexOf scanners, no backtracking regexes over the whole page):
   a hostile page of 1.5 MB must not be able to burn the Worker's CPU (ReDoS, found in review 1.1). */
const WANTED = new Set(['script', 'link', 'img', 'iframe', 'frame', 'form', 'input', 'textarea', 'meta', 'source', 'video', 'audio', 'embed', 'object', 'base']);
const RAW_TEXT = new Set(['script', 'style', 'noscript', 'template', 'svg']);
const MAX_TAG_INNER = 8192, MAX_TAGS = 4000, MAX_CLASSES = 4000;
const ATTR_RE = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
const NAME_RE = /^[a-zA-Z][a-zA-Z0-9-]{0,40}/;
export function parseAttrs(s) {
  const a = {}; let m; s = String(s).slice(0, MAX_TAG_INNER); ATTR_RE.lastIndex = 0;
  while ((m = ATTR_RE.exec(s))) { const k = m[1].toLowerCase(); if (!(k in a)) a[k] = (m[2] ?? m[3] ?? m[4] ?? '').trim(); }
  return a;
}
/* remove <!-- ... --> (an unterminated comment hides the rest, like in a browser) */
export function stripComments(html) {
  const out = []; let i = 0;
  for (;;) {
    const s = html.indexOf('<!--', i);
    if (s < 0) { out.push(html.slice(i)); break; }
    out.push(html.slice(i, s), ' ');
    const e = html.indexOf('-->', s + 4); if (e < 0) break; i = e + 3;
  }
  return out.join('');
}
/* one linear pass: every start tag, with its name and raw attribute text */
function eachTag(src, cb) {
  let i = 0;
  for (;;) {
    const lt = src.indexOf('<', i); if (lt < 0) return;
    const gt = src.indexOf('>', lt + 1); if (gt < 0) return;   // unterminated tag: nothing more to read
    i = gt + 1;
    const inner = src.slice(lt + 1, Math.min(gt, lt + 1 + MAX_TAG_INNER));
    const m = NAME_RE.exec(inner); if (!m) continue;
    if (cb(m[0].toLowerCase(), inner.slice(m[0].length), lt, i) === false) return;
  }
}
function scanHtml(html) {
  const src = stripComments(html);
  const tags = [], classes = []; let inlineScripts = 0;
  eachTag(src, (name, rest) => {
    if (WANTED.has(name)) {
      const a = parseAttrs(rest);
      if (name === 'script' && !('src' in a)) inlineScripts++;
      if (tags.length < MAX_TAGS) tags.push({ tag: name, a });
      if (a.class && classes.length < MAX_CLASSES) classes.push(a.class.slice(0, 300));
    } else if (classes.length < MAX_CLASSES && /class/i.test(rest)) {
      const a = parseAttrs(rest); if (a.class) classes.push(a.class.slice(0, 300));
    }
  });
  return { src, tags, classes, inlineScripts };
}
export function extractTags(html) { return scanHtml(html).tags; }
/* visible text: tags removed, contents of script/style/noscript/template/svg skipped */
export function visibleText(html, pre) {
  const src = pre != null ? pre : stripComments(html); const low = src.toLowerCase();
  const out = []; let i = 0;
  for (;;) {
    const lt = src.indexOf('<', i);
    if (lt < 0) { out.push(src.slice(i)); break; }
    out.push(src.slice(i, lt), ' ');
    const gt = src.indexOf('>', lt + 1); if (gt < 0) break;
    i = gt + 1;
    const m = NAME_RE.exec(src.slice(lt + 1, Math.min(gt, lt + 50)));
    if (m && RAW_TEXT.has(m[0].toLowerCase())) {
      const close = low.indexOf('</' + m[0].toLowerCase(), i);
      if (close < 0) break;
      const cgt = src.indexOf('>', close); if (cgt < 0) break; i = cgt + 1;
    }
  }
  return out.join('').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
}
function titleOf(src) {
  const low = src.toLowerCase(); const s = low.indexOf('<title'); if (s < 0) return '';
  const gt = src.indexOf('>', s); if (gt < 0) return '';
  const e = low.indexOf('</title', gt); const raw = src.slice(gt + 1, e < 0 ? gt + 1 + 2000 : Math.min(e, gt + 1 + 2000));
  return raw.replace(/\s+/g, ' ').trim().slice(0, 120);
}

/* Known-vulnerable or end-of-life front-end libraries (version from file name, CDN path or banner). */
const LIBS = [
  { name: 'jQuery', re: [/jquery[.-](\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js/i, /jquery@(\d+\.\d+\.\d+)/i, /\/jquery\/(\d+\.\d+\.\d+)\//i, /jquery\.js\?ver=(\d+\.\d+\.\d+)/i, /jQuery v(\d+\.\d+\.\d+)/],
    check: v => cmpVer(v, '3.5.0') < 0 ? { status: 'fail', fixed: '3.5.0', why: 'xss' } : null },
  { name: 'jQuery UI', re: [/jquery-ui[.-](\d+\.\d+\.\d+)/i, /jqueryui\/(\d+\.\d+\.\d+)\//i, /jquery-ui@(\d+\.\d+\.\d+)/i],
    check: v => cmpVer(v, '1.13.2') < 0 ? { status: 'warn', fixed: '1.13.2', why: 'xss' } : null },
  { name: 'Bootstrap', re: [/bootstrap[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /bootstrap@(\d+\.\d+\.\d+)/i, /\/bootstrap\/(\d+\.\d+\.\d+)\//i],
    check: v => (cmpVer(v, '3.4.1') < 0 || (v.startsWith('4.') && cmpVer(v, '4.3.1') < 0)) ? { status: 'warn', fixed: v.startsWith('4.') ? '4.3.1' : '3.4.1', why: 'xss' } : null },
  { name: 'AngularJS', re: [/angular[.-](1\.\d+\.\d+)(?:\.min)?\.js/i, /angular\.js@(1\.\d+\.\d+)/i, /angularjs\/(1\.\d+\.\d+)\//i],
    check: () => ({ status: 'warn', fixed: null, why: 'eol' }) },
  { name: 'Lodash', re: [/lodash[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /lodash@(\d+\.\d+\.\d+)/i, /\/lodash\.js\/(\d+\.\d+\.\d+)\//i],
    check: v => cmpVer(v, '4.17.21') < 0 ? { status: 'warn', fixed: '4.17.21', why: 'proto' } : null },
  { name: 'Moment.js', re: [/moment[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, /moment@(\d+\.\d+\.\d+)/i, /\/moment\.js\/(\d+\.\d+\.\d+)\//i],
    check: v => cmpVer(v, '2.29.4') < 0 ? { status: 'warn', fixed: '2.29.4', why: 'redos' } : null },
  { name: 'Vue 2', re: [/vue@(2\.\d+\.\d+)/i, /\/vue\/(2\.\d+\.\d+)\//i, /vue[.-](2\.\d+\.\d+)(?:\.min)?\.js/i],
    check: () => ({ status: 'warn', fixed: '3.x', why: 'eol' }) },
  { name: 'Handlebars', re: [/handlebars[.-](\d+\.\d+\.\d+)/i, /handlebars@(\d+\.\d+\.\d+)/i, /\/handlebars\.js\/(\d+\.\d+\.\d+)\//i],
    check: v => cmpVer(v, '4.7.7') < 0 ? { status: 'warn', fixed: '4.7.7', why: 'rce' } : null },
  { name: 'DOMPurify', re: [/dompurify@(\d+\.\d+\.\d+)/i, /\/dompurify\/(\d+\.\d+\.\d+)\//i],
    check: v => cmpVer(v, '2.5.4') < 0 ? { status: 'warn', fixed: '3.1.3', why: 'xss' } : null },
];
function banners(html) {   // first 60 "/*! ..." license banners, linear
  const out = []; let i = 0;
  while (out.length < 60) { const k = html.indexOf('/*!', i); if (k < 0) break; out.push('/*!' + html.slice(k + 3, k + 203).split('*')[0]); i = k + 3; }
  return out.join('\n');
}
export function detectLibs(html, tags) {
  const hay = tags.filter(t => t.tag === 'script' || t.tag === 'link').map(t => (t.a.src || t.a.href || '')).join('\n') + '\n' +
    banners(html);
  const found = [], seen = new Set();
  for (const lib of LIBS) for (const re of lib.re) {
    const m = re.exec(hay); if (!m) continue;
    const key = lib.name + m[1]; if (seen.has(key)) continue; seen.add(key);
    const r = lib.check(m[1]);
    found.push({ name: lib.name, version: m[1], status: r ? r.status : 'pass', fixed: r ? r.fixed : null, why: r ? r.why : null });
    break;
  }
  return found;
}

const SEED_WORDS = /(seed[\s-]?phrase|recovery[\s-]?phrase|secret[\s-]?(recovery[\s-]?)?phrase|mnemonic|private[\s-]?key|privatekey|wif[\s-]?key|wiederherstellungs(?:phrase|wörter|woerter|satz)|geheime[\s-]?phrase|seed[\s-]?wörter|seedwörter|privater[\s-]?schlüssel|backup[\s-]?phrase|(12|24)[\s-]?(words?|wörter))/i;
const FAKE_URL = /(?:https?:\/\/)?(accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|appleid\.apple\.com|www\.facebook\.com\/login|github\.com\/login|discord\.com\/oauth2|steamcommunity\.com\/openid|twitter\.com\/i\/oauth|x\.com\/i\/oauth)/i;
const FAKE_WIN = /(browser-window|window-titlebar|title-bar-controls|traffic-light|fake-window|url-bar|address-bar|chrome-tab)/i;   // tested per class attribute

export function analyzeHtml(html, pageUrl, https) {
  const base = new URL(pageUrl);
  const scan = scanHtml(html);
  const tags = scan.tags;
  const text = visibleText(html, scan.src);
  const resolve = v => { try { return new URL(v, base); } catch (e) { return null; } };
  const items = { signs: [], content: [], tls: [], perf: [] };
  const stats = { scripts: 0, extScripts: 0, styles: 0, images: 0, iframes: 0, forms: 0, inlineScripts: scan.inlineScripts };

  // mixed content + SRI
  const activeMixed = [], passiveMixed = [], noSri = [];
  for (const t of tags) {
    let url = null, active = false;
    if (t.tag === 'script' && t.a.src) { stats.scripts++; url = t.a.src; active = true; }
    else if (t.tag === 'link' && /stylesheet/i.test(t.a.rel || '') && t.a.href) { stats.styles++; url = t.a.href; active = true; }
    else if ((t.tag === 'iframe' || t.tag === 'frame') && t.a.src) { stats.iframes++; url = t.a.src; active = true; }
    else if ((t.tag === 'embed' || t.tag === 'object') && (t.a.src || t.a.data)) { url = t.a.src || t.a.data; active = true; }
    else if (t.tag === 'img' && t.a.src) { stats.images++; url = t.a.src; }
    else if ((t.tag === 'source' || t.tag === 'video' || t.tag === 'audio') && t.a.src) { url = t.a.src; }
    if (!url) continue;
    const u = resolve(url); if (!u) continue;
    if (https && u.protocol === 'http:') (active ? activeMixed : passiveMixed).push(u.href.slice(0, 120));
    if (t.tag === 'script' && t.a.src && u.host && u.host !== base.host && (u.protocol === 'https:' || u.protocol === 'http:')) {
      stats.extScripts++;
      if (!t.a.integrity) noSri.push(u.host);
    }
  }
  stats.forms = tags.filter(t => t.tag === 'form').length;
  if (https) items.tls.push({ id: 'tls.mixed', status: activeMixed.length ? 'fail' : passiveMixed.length ? 'warn' : 'pass', data: { active: activeMixed.slice(0, 5), passive: passiveMixed.slice(0, 5), activeCount: activeMixed.length, passiveCount: passiveMixed.length } });

  // libraries
  const libs = detectLibs(html, tags);
  const libBad = libs.filter(l => l.status !== 'pass');
  items.content.push({ id: 'cnt.libs', status: libBad.some(l => l.status === 'fail') ? 'fail' : libBad.length ? 'warn' : (libs.length ? 'pass' : 'info'), data: { libs } });
  const sriHosts = [...new Set(noSri)];
  items.content.push({ id: 'cnt.sri', status: stats.extScripts === 0 ? 'pass' : noSri.length ? 'info' : 'pass', data: { ext: stats.extScripts, missing: noSri.length, hosts: sriHosts.slice(0, 6) } });

  // generator / CMS version
  const gen = tags.find(t => t.tag === 'meta' && (t.a.name || '').toLowerCase() === 'generator');
  const genVal = gen ? (gen.a.content || '').slice(0, 80) : null;
  items.content.push({ id: 'cnt.generator', status: genVal && /\d/.test(genVal) ? 'warn' : 'pass', data: { value: genVal } });

  // forms
  const httpForms = [], foreignPw = [];
  const pwInputs = tags.filter(t => t.tag === 'input' && (t.a.type || '').toLowerCase() === 'password').length;
  for (const t of tags.filter(x => x.tag === 'form')) {
    const act = t.a.action ? resolve(t.a.action) : base; if (!act) continue;
    if (act.protocol === 'http:') httpForms.push(act.href.slice(0, 120));
    else if (pwInputs && act.host !== base.host && registrable(act.hostname) !== registrable(base.hostname)) foreignPw.push(act.host);
  }
  items.content.push({ id: 'cnt.forms', status: httpForms.length ? 'fail' : 'pass', data: { forms: stats.forms, http: httpForms.slice(0, 3) } });

  // ---- warning signs ----
  // recovery words / private key fields
  const fieldHits = [], numbered = new Set();
  for (const t of tags) {
    if (t.tag !== 'input' && t.tag !== 'textarea') continue;
    if (t.tag === 'input' && /^(hidden|submit|button|checkbox|radio|image|reset|file)$/i.test(t.a.type || '')) continue;
    const blob = [t.a.name, t.a.id, t.a.placeholder, t.a['aria-label'], t.a['data-label'], t.a.title, t.a.autocomplete].filter(Boolean).join(' ');
    if (SEED_WORDS.test(blob)) fieldHits.push(blob.slice(0, 60));
    const nm = /(?:^|[^a-z])(?:word|wort|seed|phrase|mnemonic)[-_ #]?(\d{1,2})(?:$|[^0-9])/i.exec(blob);
    if (nm) numbered.add(nm[1]);
  }
  const fields = tags.filter(t => t.tag === 'textarea' || (t.tag === 'input' && !/^(hidden|submit|button|checkbox|radio|image|reset|file)$/i.test(t.a.type || ''))).length;
  const textMention = SEED_WORDS.test(text);
  let seedStatus = 'pass', seedLevel = 'none';
  if (numbered.size >= 12 || fieldHits.length) { seedStatus = 'fail'; seedLevel = 'fields'; }
  else if (textMention && tags.some(t => t.tag === 'textarea') ) { seedStatus = 'warn'; seedLevel = 'text_and_textarea'; }
  else if (textMention) { seedStatus = 'pass'; seedLevel = 'text_only'; }
  items.signs.push({ id: 'signs.seed', status: seedStatus, data: { level: seedLevel, numbered: numbered.size, fields } });

  // browser-in-the-browser
  const fakeUrl = FAKE_URL.exec(text); const fakeWin = scan.classes.some(c => FAKE_WIN.test(c));
  const bitb = (fakeUrl && fakeWin) || ((fakeUrl || fakeWin) && pwInputs > 0);
  items.signs.push({ id: 'signs.bitb', status: bitb ? 'warn' : 'pass', data: { fakeUrl: fakeUrl ? fakeUrl[1] : null, fakeWindow: fakeWin, password: pwInputs > 0 } });

  // password on http / to foreign domain
  if (pwInputs) items.signs.push({ id: 'signs.password', status: !https ? 'fail' : foreignPw.length ? 'warn' : 'pass', data: { https, foreign: [...new Set(foreignPw)].slice(0, 3) } });

  return { items, stats, title: titleOf(scan.src) };
}

/* ---------- performance ---------- */
export function analyzePerf(p) {
  const out = [];
  out.push({ id: 'perf.ttfb', status: p.ttfb < 800 ? 'pass' : p.ttfb < 1800 ? 'warn' : 'fail', data: { ms: p.ttfb } });
  const kb = Math.round(p.bytes / 1024);
  out.push({ id: 'perf.size', status: kb <= 500 ? 'pass' : kb <= 1536 ? 'warn' : 'fail', data: { kb, truncated: p.truncated } });
  const enc = (p.encoding || '').toLowerCase();
  const packed = /br|gzip|zstd|deflate/.test(enc);
  // same Cloudflare zone: the edge compresses for visitors, but not for our own subrequest -> not measurable
  out.push({ id: 'perf.compression', status: packed ? 'pass' : p.sameZone ? 'info' : (kb < 10 ? 'info' : 'warn'), data: { encoding: enc || null, ...(packed || !p.sameZone ? {} : { sameZone: true }) } });
  out.push({ id: 'perf.redirects', status: p.redirects <= 1 ? 'pass' : 'warn', data: { count: p.redirects } });
  out.push({ id: 'perf.resources', status: (p.stats.scripts > 40 || p.stats.styles > 20) ? 'warn' : 'info', data: p.stats });
  const cc = p.cacheControl || '';
  out.push({ id: 'perf.cache', status: 'info', data: { value: cc ? cc.slice(0, 80) : null } });
  return out;
}

/* ---------- scoring ---------- */
const WEIGHT = { tls: 1, headers: 1, content: 1, files: 1, dns: 0.4, perf: 0.4 };
export function score(categories) {
  let s = 100; let httpsFail = false;
  for (const c of categories) {
    const w = WEIGHT[c.id]; if (w == null) continue;
    for (const it of c.items) {
      if (it.id === 'tls.https' && it.status === 'fail') httpsFail = true;
      if (it.status === 'fail') s -= 15 * w; else if (it.status === 'warn') s -= 6 * w;
    }
  }
  s = Math.max(0, Math.round(s));
  if (httpsFail) s = Math.min(s, 30);
  const grade = s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 65 ? 'C' : s >= 50 ? 'D' : s >= 35 ? 'E' : 'F';
  const signs = categories.find(c => c.id === 'signs');
  const st = signs ? signs.items.map(i => i.status) : [];
  const verdict = st.includes('fail') ? 'warn' : st.includes('warn') ? 'notice' : 'none';
  return { score: s, grade, verdict };
}
