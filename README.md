# Kallubi Site Check

Free, **passive** website check in the Kallubi look (EN/DE): warning signs of fake sites
(public CERT Polska warning list, look-alike domains, very young domains, fields asking for
recovery words, fake login windows; optional Google Safe Browsing, off by default) plus a technical grade A–F (HTTPS, certificate, security headers,
outdated libraries, DNS/e-mail, speed).

Live: <https://check.kallubi-bsv-explorer.de/>
Part of the independent Kallubi BSV project. Not an official BSV Association product.

> **Never "safe".** "No warning signs found" only means our automatic, passive checks found
> nothing at this moment. Never enter recovery words or private keys on any website.

## How it works

- Cloudflare Worker (`worker/`) + static page (`site/`), no build step, no npm dependencies.
- One check = the public start page once, plus `robots.txt`, `security.txt` and one `http://`
  request (redirect test). No port scans, no attacks, no logins, honest User-Agent
  `KallubiSiteCheck/1.1`. Probing for `.git`/`.env` exists in the code but is **off**
  (`EXPOSED_PROBES=0`) so the tool cannot be used to hunt other people's leaks.
- Analysis is linear-time (no backtracking regex over hostile HTML), body cap 1.5 MB,
  timeouts on every request, 28 s total.

## Security model (short)

| Risk | Protection |
|---|---|
| SSRF | Only http/https on ports 80/443, no IP literals in any notation (decimal, hex, octal, IPv6, IDNA digits), no internal names, no credentials. Every address of every redirect hop is resolved (A **and** AAAA, fail closed) and must be public. Redirects are followed manually (max. 5). |
| DNS rebinding | Residual risk: `fetch()` resolves again after our check. Workers egress from Cloudflare's network and cannot reach private networks, so a rebind can only point to another public address. |
| XSS | Report values are escaped; the browser additionally whitelists status values and numbers. Strict CSP with per-response nonce, no inline script/style, `frame-ancestors 'none'`. |
| Abuse / cost | Cloudflare Turnstile (hostname + action verified, fail closed), 20 fresh checks per visitor per UTC day (IPv6 counted per /64), 12 per target host per hour, 3,000 per day in total, 10-minute result cache, kill switch `CHECK_ENABLED`. With `REQUIRE_TURNSTILE=1` a missing secret pauses the tool. |
| Privacy | No IPs, checked URLs or results are logged or stored. The daily limit uses a salted SHA-256 whose salt is random per day and deleted with the day's rows. `observability` off, no `console.log`. |

## CERT Polska warning list

- Uses the public warning list of [CERT Polska](https://cert.pl/en/warning-list/) (NASK): domains used for phishing and fraud.
- The whole list (`hole.cert.pl/domains/v2/domains.txt`) is downloaded by the Worker and matched there.
  **The address a visitor checks is never sent to CERT Polska.**
- Refreshed at most every 15 minutes (memory + Cache API, conditional request with `ETag`); an older copy is used while
  refreshing, a copy older than 24 hours is never used. If the list is unavailable the item says so and the check continues.
- Matching: the host and its parent domains down to the registrable domain (an entry `a.example.com` also covers
  `b.a.example.com`, never `example.com`). Binary search on the sorted list, about 1 µs per lookup.
- Wording: "reported to CERT Polska" – a report, not proof. Independent use, no partnership with CERT Polska.
  Switch off with `CERTPL_ENABLED=0`.
- Tested: no match among the top 10,000 sites of the Tranco list.

## Google Safe Browsing (optional, off by default)

- **Off unless you set a key.** Without the Worker secret `GOOGLE_SAFE_BROWSING_KEY` the tool
  shows no Google line or note at all and sends nothing to Google. The hosted tool currently
  runs without it.
- Server side only. The key is sent in the `X-Goog-Api-Key` header, never to the browser.
- Uses Safe Browsing **v5** `urls:search` (v4 support ends 31 March 2027) with automatic
  fallback to the v4 Lookup API. Only origin + path are sent (no query string).
- Results are cached exactly as long as Google allows (`cacheDuration`); a warning is only
  shown while that time is valid. Wording follows Google's rules ("suspected", "may"),
  with learn-more links and the line **"Advisory provided by Google"**.
- Non-commercial use only (Google terms). This tool is free and has no ads.

## Run locally

```
npx wrangler@4.156.0 dev --local --ip 127.0.0.1 --port 18810 -c wrangler.local.jsonc
# optional Safe Browsing mock:
python3 tests/gsb-mock.py &   # then add: --var GOOGLE_SAFE_BROWSING_KEY:local-test-key --var GSB_TEST_ENDPOINT:http://127.0.0.1:18820
```

Tests: `node tests/unit.mjs`, `node tests/security.mjs` (mocked network), and with the dev
server running `python3 tests/e2e.py`, `python3 tests/e2e-warnings.py`,
`python3 tests/e2e-engines.py` (Chromium, Firefox, WebKit; Playwright). The e2e tests above
expect the Safe Browsing mock; `python3 tests/e2e-nogsb.py <url>` checks the default mode
without a key (no Google line, nothing sent to Google).
`node tests/warnlist.mjs` tests the warning list offline; `python3 tests/e2e-certpl.py` needs
`python3 tests/certpl-mock.py &` and a dev server with `--var CERTPL_TEST_URL:http://127.0.0.1:18860/list.txt`.

## Deploy

See `wrangler.example.jsonc`. Set secrets with `wrangler secret put TURNSTILE_SECRET` and
(optional) `wrangler secret put GOOGLE_SAFE_BROWSING_KEY`. Never put secrets in config files.

## Disclaimer (liability notice)

This software and the hosted tool are provided **"AS IS", without warranty of any kind**,
express or implied (see sections 7 and 8 of the [Apache License 2.0](LICENSE)). A report is
an automatic, passive snapshot, not a security audit, not a guarantee and not legal advice.
The authors are not liable for any loss or damage arising from its use or from decisions
based on a report, including loss of funds. If the optional Google Safe Browsing check is
switched on: Google cannot guarantee that its Safe Browsing information is comprehensive and
error-free: some risky sites may not be identified, and some safe sites may be identified in error.

**Haftungshinweis (DE):** Software und Tool werden **ohne jede Gewährleistung** bereitgestellt
(siehe Abschnitte 7 und 8 der Apache-Lizenz 2.0). Ein Bericht ist eine automatische, passive
Momentaufnahme, keine Sicherheitsprüfung, keine Garantie und keine Rechtsberatung. Keine
Haftung für Schäden oder Verluste durch die Nutzung oder durch Entscheidungen auf Grundlage
eines Berichts, auch nicht für verlorene Coins.

## License

Apache-2.0 (see `LICENSE` and `NOTICE`). The Kallubi name and logos are not licensed.
