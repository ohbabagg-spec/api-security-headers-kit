# API & Web Security Headers Kit

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#audit-cli)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-blue)](#audit-cli)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Production-ready **HTTP security header templates** for Nginx, Caddy, FastAPI, Express, and static hosts (`_headers`), plus a **zero-dependency Python auditor CLI** that checks any URL's headers and scores them `A–F`.

---

## What's Included

| File | Purpose |
| --- | --- |
| `nginx-security-headers.conf` | Hardened Nginx snippet (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy) |
| `fastapi_middleware.py` | Drop-in Starlette/FastAPI security headers middleware |
| `express-headers.js` | Minimal zero-dependency Express security headers middleware |
| `_headers` | Netlify / Cloudflare Pages static site headers template |
| `check_headers.py` | Zero-dependency CLI that fetches a URL's HTTP headers and grades security posture |

## Audit CLI

```bash
python check_headers.py https://example.com
```

> Always test Content-Security-Policy (CSP) with `Content-Security-Policy-Report-Only` first on existing apps so you don't block legitimate scripts or fonts.

## License

Released under the [MIT License](LICENSE).
