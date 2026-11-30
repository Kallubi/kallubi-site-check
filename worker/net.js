/* Kallubi Site Check · network helpers. Every outbound request has a timeout and a size cap.
   Target site: only GET/HEAD of public pages, redirects followed manually and re-checked. */
import { normalizeInput, checkHostname, isPublicV4, isPublicV6, GuardError } from './netguard.js';

export const UA = 'KallubiSiteCheck/1.1 (+https://kallubi-bsv-explorer.de/; passive one-page check)';
const DOH = 'https://cloudflare-dns.com/dns-query';

export async function timed(url, init, ms) {
  const ac = new AbortController(); const t = setTimeout(() => ac.abort('timeout'), ms);
  try { return await fetch(url, Object.assign({}, init, { signal: ac.signal })); }
  finally { clearTimeout(t); }
}

/* ---- DNS over HTTPS (Cloudflare 1.1.1.1) ---- */
export async function doh(name, type) {
  try {
    const r = await timed(DOH + '?name=' + encodeURIComponent(name) + '&type=' + type + '&do=1', { headers: { Accept: 'application/dns-json' } }, 5000);
    if (!r.ok) return { ok: false };
    const j = await r.json();
    const code = { A: 1, AAAA: 28, CNAME: 5, MX: 15, TXT: 16, CAA: 257, NS: 2 }[type];
    const ans = (j.Answer || []).filter(a => a.type === code).map(a => String(a.data));
    return { ok: true, status: j.Status, ad: !!j.AD, answers: ans };
  } catch (e) { return { ok: false }; }
}

/* Resolve and make sure every address is public. Throws GuardError. */
export async function assertPublicHost(host) {
  const [a, aaaa] = await Promise.all([doh(host, 'A'), doh(host, 'AAAA')]);
  // fail closed: if one address family could not be checked we do not know where fetch() would connect
  if (!a.ok || !aaaa.ok) throw new GuardError('dns_failed');
  if (![0, 3].includes(a.status) || ![0, 3].includes(aaaa.status)) throw new GuardError('dns_failed');
  const v4 = a.ok ? a.answers.filter(x => /^\d+\.\d+\.\d+\.\d+$/.test(x)) : [];
  const v6 = aaaa.ok ? aaaa.answers.filter(x => x.includes(':')) : [];
  if (!v4.length && !v6.length) throw new GuardError(a.status === 3 ? 'dns_nxdomain' : 'dns_no_address');
  if (v4.some(ip => !isPublicV4(ip)) || v6.some(ip => !isPublicV6(ip))) throw new GuardError('host_not_public');
  return { v4, v6, ad: a.ad || aaaa.ad };
}

/* Read at most `cap` bytes of a body. */
async function readCapped(res, cap) {
  if (!res.body) return { text: '', bytes: 0, truncated: false };
  const reader = res.body.getReader(); const chunks = []; let n = 0, truncated = false;
  while (true) {
    const { done, value } = await reader.read(); if (done) break;
    n += value.byteLength;
    if (n > cap) { chunks.push(value.slice(0, value.byteLength - (n - cap))); truncated = true; try { await reader.cancel(); } catch (e) {} break; }
    chunks.push(value);
  }
  const buf = new Uint8Array(Math.min(n, cap)); let o = 0; for (const c of chunks) { buf.set(c, o); o += c.byteLength; }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(buf), bytes: n, truncated };
}

/* GET a page like a normal visitor, following up to 5 redirects manually (each hop re-validated). */
export async function fetchPage(startUrl, opts) {
  const o = Object.assign({ maxHops: 5, cap: 1536 * 1024, timeout: 9000, ownHosts: [], method: 'GET', readBody: true }, opts || {});
  let url = new URL(startUrl.href || startUrl);
  const hops = []; const seenHosts = o.dnsCache || new Map();   // shared between the https try and the http fallback (subrequest budget)
  const t0 = Date.now();
  for (let i = 0; i <= o.maxHops; i++) {
    const host = checkHostname(url.hostname, o.ownHosts);
    if (!seenHosts.has(host)) seenHosts.set(host, await assertPublicHost(host));
    const t1 = Date.now();
    let res;
    try {
      res = await timed(url.href, { method: o.method, redirect: 'manual', headers: { 'User-Agent': UA, Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5', 'Accept-Language': 'en,de;q=0.8', 'Accept-Encoding': 'gzip, br' } }, o.timeout);
    } catch (e) {
      const msg = String(e && (e.message || e)).toLowerCase();
      throw new GuardError(/timeout|abort/.test(msg) ? 'fetch_timeout' : /certificate|ssl|tls|handshake/.test(msg) ? 'tls_error' : 'fetch_failed');
    }
    const ttfb = Date.now() - t1;
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      let next; try { next = new URL(res.headers.get('location'), url); } catch (e) { throw new GuardError('bad_redirect'); }
      hops.push({ url: url.href.slice(0, 300), status: res.status });
      try { await res.body?.cancel(); } catch (e) {}
      if (next.protocol !== 'https:' && next.protocol !== 'http:') throw new GuardError('bad_redirect');
      if (next.username || next.password || (next.port && next.port !== '443' && next.port !== '80')) throw new GuardError('bad_redirect');
      url = next; continue;
    }
    let body = { text: '', bytes: 0, truncated: false };
    if (o.readBody && o.method === 'GET') {
      try { body = await readCapped(res, o.cap); } catch (e) { body = { text: '', bytes: 0, truncated: true }; }
    } else { try { await res.body?.cancel(); } catch (e) {} }
    return { finalUrl: url, status: res.status, headers: res.headers, hops, ttfb, total: Date.now() - t0, body, dns: seenHosts.get(url.hostname.toLowerCase()) };
  }
  throw new GuardError('too_many_redirects');
}

/* Small GET for a well-known file on the same host (no redirects across hosts, 64 KB cap). */
export async function fetchSmall(url, ms) {
  try {
    const r = await timed(url, { redirect: 'manual', headers: { 'User-Agent': UA, Accept: 'text/plain,*/*;q=0.5' } }, ms || 5000);
    const ct = r.headers.get('content-type') || '';
    let text = '';
    if (r.status === 200 && r.body) {
      const reader = r.body.getReader(); let n = 0; const parts = [];
      while (n < 65536) { const { done, value } = await reader.read(); if (done) break; parts.push(value); n += value.byteLength; }
      try { await reader.cancel(); } catch (e) {}
      const buf = new Uint8Array(Math.min(n, 65536)); let off = 0; for (const p of parts) { const take = Math.min(p.byteLength, buf.length - off); buf.set(p.slice(0, take), off); off += take; if (off >= buf.length) break; }
      text = new TextDecoder().decode(buf);
    } else { try { await r.body?.cancel(); } catch (e) {} }
    return { status: r.status, ct, text, location: r.headers.get('location') };
  } catch (e) { return { status: 0, ct: '', text: '' }; }
}

/* Newest public certificate for the host from Certificate Transparency logs (SSLMate Cert Spotter). */
export async function ctLookup(host, reg) {
  try {
    const r = await timed('https://api.certspotter.com/v1/issuances?domain=' + encodeURIComponent(reg) + '&include_subdomains=' + (reg !== host) + '&expand=dns_names&expand=issuer', { headers: { Accept: 'application/json', 'User-Agent': UA } }, 6000);
    if (!r.ok) return { ok: false, status: r.status };
    const list = await r.json(); if (!Array.isArray(list)) return { ok: false };
    const now = Date.now(); const h = host.toLowerCase();
    const covers = names => (names || []).some(n => { n = String(n).toLowerCase(); return n === h || (n.startsWith('*.') && h.endsWith(n.slice(1)) && h.split('.').length === n.split('.').length); });
    const valid = list.filter(c => !c.revoked && covers(c.dns_names) && Date.parse(c.not_before) <= now);
    if (!valid.length) return { ok: true, found: false };
    valid.sort((a, b) => Date.parse(b.not_after) - Date.parse(a.not_after));
    const c = valid[0];
    const issuer = c.issuer && (c.issuer.friendly_name || c.issuer.name) ? String(c.issuer.friendly_name || c.issuer.name).replace(/^.*?O=([^,]+).*$/, '$1').slice(0, 60) : null;
    return { ok: true, found: true, notAfter: c.not_after, notBefore: c.not_before, issuer, count: valid.length };
  } catch (e) { return { ok: false }; }
}

/* Domain registration date via RDAP (many ccTLDs such as .de do not publish it). */
export async function rdapLookup(reg) {
  try {
    const r = await timed('https://rdap.org/domain/' + encodeURIComponent(reg), { headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': UA } }, 6000);
    if (!r.ok) return { ok: false, status: r.status };
    const j = await r.json();
    const ev = (j.events || []).find(e => /registration/i.test(e.eventAction || ''));
    return { ok: true, registered: ev ? ev.eventDate : null };
  } catch (e) { return { ok: false }; }
}

export { normalizeInput, GuardError };
