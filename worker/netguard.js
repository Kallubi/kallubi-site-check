/* Kallubi Site Check · input validation and SSRF guard.
   Only public http(s) hosts on the default ports. No IP literals, no internal names,
   every resolved address must be public. Re-run for every redirect hop. */

const BLOCKED_SUFFIX = ['localhost', 'local', 'internal', 'lan', 'home', 'home.arpa', 'intranet', 'corp',
  'onion', 'test', 'invalid', 'example', 'localdomain', 'arpa'];
const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

export class GuardError extends Error { constructor(code) { super(code); this.code = code; } }

/* Normalise what a visitor typed. Returns a URL object or throws GuardError. */
export function normalizeInput(raw, ownHosts) {
  let s = String(raw == null ? '' : raw).trim();
  if (!s) throw new GuardError('url_empty');
  if (s.length > 2000) throw new GuardError('url_too_long');
  if (/\s/.test(s)) throw new GuardError('url_invalid');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(s) && !/^[^:]+:\d/.test(s)) throw new GuardError('scheme_not_allowed');
    s = 'https://' + s;
  }
  let u;
  try { u = new URL(s); } catch (e) { throw new GuardError('url_invalid'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new GuardError('scheme_not_allowed');
  if (u.username || u.password) throw new GuardError('credentials_not_allowed');
  if (u.port && !((u.protocol === 'https:' && u.port === '443') || (u.protocol === 'http:' && u.port === '80'))) throw new GuardError('port_not_allowed');
  checkHostname(u.hostname, ownHosts);
  u.hash = '';
  return u;
}

export function checkHostname(hostRaw, ownHosts) {
  const host = String(hostRaw || '').toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253) throw new GuardError('host_invalid');
  if (host.startsWith('[') || /^[0-9.]+$/.test(host) || /^0x/i.test(host) || host.includes(':')) throw new GuardError('ip_not_allowed');
  const labels = host.split('.');
  if (labels.length < 2) throw new GuardError('host_invalid');
  for (const l of labels) if (!LABEL_RE.test(l)) throw new GuardError('host_invalid');
  if (/^[0-9]+$/.test(labels[labels.length - 1])) throw new GuardError('ip_not_allowed');
  for (const suf of BLOCKED_SUFFIX) if (host === suf || host.endsWith('.' + suf)) throw new GuardError('host_not_public');
  if (ownHosts && ownHosts.includes(host)) throw new GuardError('host_self');
  return host;
}

/* ---- IP classification ---- */
function v4ToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
const V4_BLOCK = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
].map(([a, m]) => [v4ToInt(a), m]);
export function isPublicV4(ip) {
  const n = v4ToInt(ip);
  if (n == null) return false;
  for (const [base, m] of V4_BLOCK) { const mask = m === 0 ? 0 : (~0 << (32 - m)) >>> 0; if (((n & mask) >>> 0) === base) return false; }
  return true;
}
function expandV6(ip) {
  let s = ip.toLowerCase();
  if (s.includes('.')) {           // ::ffff:1.2.3.4
    const i = s.lastIndexOf(':'); const v4 = s.slice(i + 1); const n = v4ToInt(v4); if (n == null) return null;
    s = s.slice(0, i + 1) + ((n >>> 16).toString(16)) + ':' + ((n & 0xffff).toString(16));
  }
  const halves = s.split('::'); if (halves.length > 2) return null;
  const a = halves[0] ? halves[0].split(':') : []; const b = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - a.length - b.length : 0; if (fill < 0) return null;
  const parts = [...a, ...Array(fill).fill('0'), ...b]; if (parts.length !== 8) return null;
  const out = parts.map(x => parseInt(x || '0', 16)); if (out.some(x => isNaN(x) || x < 0 || x > 0xffff)) return null;
  return out;
}
export function isPublicV6(ip) {
  const w = expandV6(ip); if (!w) return false;
  if (w.every(x => x === 0)) return false;                                   // ::
  if (w.slice(0, 7).every(x => x === 0) && w[7] === 1) return false;          // ::1
  if (w.slice(0, 5).every(x => x === 0) && w[5] === 0xffff) {                 // ::ffff:a.b.c.d
    return isPublicV4([w[6] >> 8, w[6] & 255, w[7] >> 8, w[7] & 255].join('.'));
  }
  if ((w[0] & 0xfe00) === 0xfc00) return false;  // fc00::/7 unique local
  if ((w[0] & 0xffc0) === 0xfe80) return false;  // fe80::/10 link local
  if ((w[0] & 0xff00) === 0xff00) return false;  // multicast
  if (w[0] === 0x2001 && w[1] === 0x0db8) return false; // documentation
  if (w[0] === 0x0064 && w[1] === 0xff9b) return false; // NAT64
  if (w[0] === 0x2002) return false;             // 6to4 (may embed private v4)
  if (w[0] === 0x2001 && w[1] === 0) return false;      // Teredo
  return (w[0] & 0xe000) === 0x2000;             // only global unicast 2000::/3
}

/* Rate-limit bucket: IPv6 visitors are counted per /64 (one home/phone line gets a whole /64,
   so rotating addresses inside it must not reset the daily limit). IPv4 stays per address. */
export function visitorBucket(ip) {
  const s = String(ip || '');
  if (s.includes(':')) { const w = expandV6(s); return w ? 'v6:' + w.slice(0, 4).map(x => x.toString(16)).join(':') + '::/64' : 'v6:bad'; }
  return 'v4:' + s;
}
