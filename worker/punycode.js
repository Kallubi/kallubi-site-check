/* Minimal RFC 3492 punycode decoder (labels only) for showing IDN hosts and spotting look-alikes. */
const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, IBIAS = 72, IN = 128;
function adapt(delta, num, first) {
  delta = first ? Math.floor(delta / DAMP) : delta >> 1; delta += Math.floor(delta / num);
  let k = 0; while (delta > ((BASE - TMIN) * TMAX) >> 1) { delta = Math.floor(delta / (BASE - TMIN)); k += BASE; }
  return k + Math.floor(((BASE - TMIN + 1) * delta) / (delta + SKEW));
}
function digit(c) { if (c - 48 < 10) return c - 22; if (c - 65 < 26) return c - 65; if (c - 97 < 26) return c - 97; return BASE; }
export function decodeLabel(input) {
  const out = []; let i = 0, n = IN, bias = IBIAS;
  let b = input.lastIndexOf('-'); if (b < 0) b = 0;
  for (let j = 0; j < b; j++) { if (input.charCodeAt(j) >= 0x80) throw new Error('bad'); out.push(input.charCodeAt(j)); }
  for (let idx = b > 0 ? b + 1 : 0; idx < input.length;) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (idx >= input.length) throw new Error('bad');
      const d = digit(input.charCodeAt(idx++)); if (d >= BASE) throw new Error('bad');
      i += d * w; const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (d < t) break; w *= BASE - t;
    }
    const len = out.length + 1; bias = adapt(i - oldi, len, oldi === 0);
    n += Math.floor(i / len); i %= len; out.splice(i++, 0, n);
  }
  return String.fromCodePoint(...out);
}
export function toUnicodeHost(host) {
  return host.split('.').map(l => { if (!l.startsWith('xn--')) return l; try { return decodeLabel(l.slice(4)); } catch (e) { return l; } }).join('.');
}
