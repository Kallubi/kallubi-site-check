# Changelog

## 1.2.1 – 2026-12
- Quotation marks now follow the page language (English “…”, German „…“) for the page title and brand names in the report. New test `tests/e2e-quotes.py`.

## 1.2.0 – 2026-12
- CERT Polska warning list: whole list downloaded and matched in the Worker (the checked address is never sent), host + parent domains, 15-minute refresh, graceful when unavailable, EN/DE.
- Fix: for sites in the same Cloudflare zone as the checker (`SAME_ZONE`), compression and the http→https redirect are shown as "not measurable from our server" instead of a wrong deduction (Cloudflare skips its edge rules for same-zone subrequests).

## 1.1.0 – 2026-12
- Optional Google Safe Browsing (v5 `urls:search`, v4 Lookup fallback), server side, cached per Google's rules, "Advisory provided by Google". Off by default: without a key nothing is shown and nothing is sent to Google.
- Security: linear-time HTML parser (ReDoS fix), A+AAAA must both resolve (fail closed), shared DNS budget for the http fallback, Turnstile hostname/action/remote IP checks with fail-closed errors, `REQUIRE_TURNSTILE`, IPv6 rate-limit buckets per /64, report sanitising in the browser, inert copy-to-text, header value caps.
- Privacy paragraph on the page (EN/DE), Google protection notice before the first check.
- Cross-browser tests (Chromium, Firefox, WebKit), desktop and mobile.

## 1.0.0 – 2026-11
- First version: warning signs, HTTPS/certificate, security headers, code & libraries, public files, DNS/e-mail, speed; EN/DE; Turnstile; limits; no logging.
