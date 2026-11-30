/* Kallubi Site Check · runs one passive check of one public URL. */
import { fetchPage, fetchSmall, doh, ctLookup, rdapLookup, GuardError } from './net.js';
import { analyzeHeaders, analyzeHsts, analyzeHtml, analyzePerf, lookalike, registrable, isFreeHosting, score } from './analyze.js';

const DAY = 86400000;

export async function runCheck(inputUrl, env, ownHosts) {
  const t0 = Date.now();
  const host = inputUrl.hostname.toLowerCase();
  const reg = registrable(host);
  const zone = String((env && env.SAME_ZONE) || '').toLowerCase();
  const inZone = h => !!zone && (h === zone || h.endsWith('.' + zone));
  // things that do not touch the target site run in parallel with the page load
  const sideP = Promise.all([
    ctLookup(host, reg), rdapLookup(reg),
    doh(reg, 'CAA'), host !== reg ? doh(host, 'CAA') : Promise.resolve(null),
    doh(reg, 'MX'), doh(reg, 'TXT'), doh('_dmarc.' + reg, 'TXT'), doh(host, 'AAAA'), doh(host, 'A'),
  ]);

  let page = null, pageErr = null; const dnsCache = new Map();
  try { page = await fetchPage(inputUrl, { ownHosts, dnsCache }); }
  catch (e) {
    if (e instanceof GuardError && !['fetch_failed', 'fetch_timeout', 'tls_error'].includes(e.code)) throw e;
    pageErr = e instanceof GuardError ? e.code : 'fetch_failed';
  }
  // an https start that failed: try plain http once so we can say "no working HTTPS"
  let httpFallback = null;
  if (!page && inputUrl.protocol === 'https:') {
    try { const u = new URL(inputUrl.href); u.protocol = 'http:'; httpFallback = await fetchPage(u, { ownHosts, dnsCache, maxHops: 3 }); } catch (e) {}
    if (httpFallback && httpFallback.finalUrl.protocol === 'https:') { page = httpFallback; httpFallback = null; pageErr = null; }
    else if (httpFallback) { page = httpFallback; }
  }
  if (!page) throw new GuardError(pageErr || 'fetch_failed');

  const final = page.finalUrl; const https = final.protocol === 'https:';
  const fhost = final.hostname.toLowerCase();
  const sameZone = inZone(fhost);
  // second requests to the target: http->https redirect, security.txt, robots.txt (same host only)
  const origin = final.origin;
  const tasks = [
    https && inputUrl.protocol === 'https:' && !page.hops.length ? fetchSmall('http://' + fhost + '/', 5000) : Promise.resolve(null),
    fetchSmall(origin + '/.well-known/security.txt', 5000),
    fetchSmall(origin + '/robots.txt', 5000),
  ];
  const probes = env.EXPOSED_PROBES === '1';
  if (probes) tasks.push(fetchSmall(origin + '/.git/HEAD', 4000), fetchSmall(origin + '/.env', 4000));
  const [httpR, secR, robR, gitR, envR] = await Promise.all(tasks);
  const [ct, rdap, caaReg, caaHost, mx, txt, dmarc, aaaa, a] = await sideP;

  const cats = { signs: [], tls: [], headers: [], content: [], files: [], dns: [], perf: [] };
  const html = analyzeHtml(page.body.text || '', final.href, https);

  /* ---- warning signs ---- */
  const la = lookalike(fhost);
  const strong = la.matches.filter(m => ['homoglyph', 'typo', 'subdomain'].includes(m.kind));
  cats.signs.push({ id: 'signs.lookalike', status: strong.length ? 'fail' : la.matches.length ? 'warn' : 'pass',
    data: { matches: la.matches.slice(0, 3), official: la.official || null, unicode: la.unicode, punycode: la.punycode } });
  if (fhost !== host) {
    const la2 = lookalike(host); if (la2.matches.length) cats.signs.push({ id: 'signs.lookalike_start', status: 'warn', data: { host, matches: la2.matches.slice(0, 3) } });
    if (registrable(fhost) !== reg) cats.signs.push({ id: 'signs.redirect_other', status: 'info', data: { from: host, to: fhost } });
  }
  if (rdap.ok && rdap.registered) {
    const days = Math.floor((Date.now() - Date.parse(rdap.registered)) / DAY);
    cats.signs.push({ id: 'signs.age', status: days < 30 ? 'fail' : days < 180 ? 'warn' : 'pass', data: { days, date: rdap.registered.slice(0, 10) } });
  } else cats.signs.push({ id: 'signs.age', status: 'info', data: { unknown: true, tld: reg.split('.').pop() } });
  if (isFreeHosting(fhost)) cats.signs.push({ id: 'signs.freehost', status: 'info', data: { suffix: fhost.split('.').slice(-2).join('.') } });
  cats.signs.push(...html.items.signs);

  /* ---- HTTPS / certificate ---- */
  cats.tls.push({ id: 'tls.https', status: https ? 'pass' : 'fail', data: { tlsError: pageErr === 'tls_error' || (!!httpFallback && inputUrl.protocol === 'https:'), status: page.status } });
  if (httpR) {
    const loc = httpR.location || '';
    const redirOk = httpR.status >= 300 && httpR.status < 400 && /^https:\/\//i.test(loc);
    // same Cloudflare zone as this checker: the zone's edge rules (e.g. "Always Use HTTPS") are skipped for our own subrequest -> not measurable
    if (!redirOk && sameZone) cats.tls.push({ id: 'tls.redirect', status: 'info', data: { status: httpR.status, sameZone: true } });
    else cats.tls.push({ id: 'tls.redirect', status: redirOk ? 'pass' : (httpR.status === 0 || httpR.status >= 500) ? 'info' : 'warn', data: { status: httpR.status } });
  } else if (page.hops.length) {
    const firstHttp = page.hops[0].url.startsWith('http:');
    cats.tls.push({ id: 'tls.redirect', status: firstHttp && https ? 'pass' : 'info', data: { viaHops: true } });
  }
  if (https) {
    if (ct.ok && ct.found) {
      const days = Math.floor((Date.parse(ct.notAfter) - Date.now()) / DAY);
      cats.tls.push({ id: 'tls.cert', status: days < 0 ? 'fail' : days < 14 ? 'warn' : 'pass', data: { days, until: ct.notAfter.slice(0, 10), issuer: ct.issuer } });
    } else cats.tls.push({ id: 'tls.cert', status: 'info', data: { unknown: true } });
  }
  cats.tls.push(analyzeHsts(page.headers.get('strict-transport-security'), https));
  cats.tls.push(...html.items.tls);

  /* ---- headers ---- */
  cats.headers.push(...analyzeHeaders(page.headers, https));

  /* ---- content ---- */
  const ctype = (page.headers.get('content-type') || '').toLowerCase();
  const limited = page.status >= 400 || !/html/.test(ctype) || page.body.bytes < 200;
  if (limited) cats.content.push({ id: 'cnt.limited', status: 'info', data: { status: page.status, type: ctype.split(';')[0] || null } });
  cats.content.push(...html.items.content);

  /* ---- files ---- */
  if (secR) {
    const ok = secR.status === 200 && /contact:/i.test(secR.text) && !/<html/i.test(secR.text);
    const exp = /^expires:\s*(.+)$/im.exec(secR.text || '');
    const expired = ok && exp && Date.parse(exp[1].trim()) < Date.now();
    cats.files.push({ id: 'files.securitytxt', status: ok ? (expired ? 'warn' : 'pass') : 'info', data: { expired: !!expired } });
  }
  if (robR) cats.files.push({ id: 'files.robots', status: 'info', data: { found: robR.status === 200 && !/<html/i.test(robR.text), sitemap: /sitemap:/i.test(robR.text || '') } });
  if (probes) {
    const git = gitR && gitR.status === 200 && /^ref:\s*refs\//.test(gitR.text);
    const dotenv = envR && envR.status === 200 && !/<html|<!doctype/i.test(envR.text) && /^[A-Z][A-Z0-9_]{2,}=/m.test(envR.text);
    const exposed = [git ? '/.git/HEAD' : null, dotenv ? '/.env' : null].filter(Boolean);
    cats.files.push({ id: 'files.exposed', status: exposed.length ? 'fail' : 'pass', data: { exposed } });
  }

  /* ---- DNS ---- */
  cats.dns.push({ id: 'dns.dnssec', status: a && a.ad ? 'pass' : 'info', data: {} });
  const caa = (caaHost && caaHost.answers.length ? caaHost : caaReg);
  cats.dns.push({ id: 'dns.caa', status: caa && caa.ok && caa.answers.length ? 'pass' : 'info', data: { count: caa && caa.answers ? caa.answers.length : 0 } });
  cats.dns.push({ id: 'dns.ipv6', status: aaaa && aaaa.answers.length ? 'pass' : 'info', data: {} });
  const hasMx = mx && mx.answers.some(x => !/^0 \.$/.test(x.trim()));
  const spf = txt && txt.answers.find(x => /v=spf1/i.test(x));
  const dm = dmarc && dmarc.answers.find(x => /v=dmarc1/i.test(x));
  const pol = dm ? ((/p=(none|quarantine|reject)/i.exec(dm) || [])[1] || '').toLowerCase() : null;
  cats.dns.push({ id: 'dns.email', status: hasMx ? (spf && dm ? 'pass' : 'warn') : (spf || dm ? 'pass' : 'info'), data: { mx: !!hasMx, spf: !!spf, dmarc: !!dm, policy: pol } });

  /* ---- performance (measured from the checking server, not your device) ---- */
  cats.perf.push(...analyzePerf({ sameZone, ttfb: page.ttfb, bytes: page.body.bytes, truncated: page.body.truncated, encoding: page.headers.get('content-encoding'),
    redirects: page.hops.length, stats: html.stats, cacheControl: page.headers.get('cache-control') }));

  const categories = Object.entries(cats).map(([id, items]) => ({ id, items }));
  const s = score(categories);
  return {
    ok: true, version: 1,
    target: { input: inputUrl.href, final: final.href.slice(0, 500), host: fhost, unicode: la.unicode, status: page.status, title: html.title,
      hops: page.hops.map(h => ({ url: h.url, status: h.status })) },
    checked_at: new Date().toISOString(), took_ms: Date.now() - t0,
    verdict: s.verdict, grade: s.grade, score: s.score, categories,
    probes: probes,
  };
}
