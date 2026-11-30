# Security policy

## What this tool does

- Loads the public start page of a website the visitor typed, once, plus `robots.txt`,
  `security.txt` and one plain `http://` request, and reports what it sees.
- Runs as a Cloudflare Worker. It stores no IP addresses, checked URLs or results
  (only a 10-minute result cache keyed by the checked address, and a daily-salted counter
  for the visitor limit).

## Hardening (1.1.0)

- SSRF: scheme/port/credential checks, no IP literals in any notation, internal suffixes
  blocked, A and AAAA resolved for every hop (fail closed), every address must be public
  (IPv4 special ranges, IPv6 ULA/link-local/multicast/NAT64/6to4/Teredo/mapped ranges),
  manual redirects (max. 5), own hostname refused.
- CPU: linear-time HTML scanning (found and fixed a ReDoS in 1.1.0), size and time caps.
- Abuse: Turnstile verified server side with hostname, action, remote IP and idempotency key;
  verification errors fail closed; per-visitor (IPv6 per /64), per-host and global limits;
  kill switch; `REQUIRE_TURNSTILE` fails closed if the secret is missing.
- Page: CSP with nonce, HSTS, nosniff, `X-Frame-Options: DENY`, COOP, Permissions-Policy,
  no inline code; hostile report content is rendered as text only (tested in Chromium,
  Firefox and WebKit).
- Google Safe Browsing key: Worker secret only, header not URL, never sent to the browser;
  a local test endpoint override only accepts `http://127.0.0.1:<port>`.

## Known limits

- DNS rebinding between our DNS check and `fetch()` cannot be fully excluded in Workers;
  Cloudflare's network has no route to private networks, which limits the impact.
- Only static HTML is analysed; forms built later by JavaScript are not seen.
- The certificate is taken from public CT logs (Workers cannot read the served certificate).

## Reporting a vulnerability

Please report security problems **privately** and give us reasonable time to fix them
before publishing details.

- Preferred: GitHub private vulnerability reporting ("Security" tab → "Report a
  vulnerability"), once enabled on the repository.
- Alternative: email **Kallubi@proton.me**, subject "Kallubi Site Check security".

Please do **not** test against third-party websites you do not own, and do not run load
tests against the hosted tool. There is no bug bounty at this stage.

## In scope

- SSRF or any way to make the Worker reach non-public addresses or other ports
- XSS or HTML injection in the report page
- Bypassing Turnstile or the rate limits, or making the tool attack / overload third parties
- Leaks of secrets or visitor data

## Out of scope

- Missing best-practice headers that have no concrete impact
- Findings that need a compromised device or browser
- Results of Google Safe Browsing itself (report those to Google)
