#!/usr/bin/env python3
"""Zero-dependency HTTP security header checker and A-F grader."""

from __future__ import annotations

import argparse
import urllib.error
import urllib.request

EXPECTED: list[tuple[str, int, str]] = [
    ("strict-transport-security", 20, "Enforces HTTPS and prevents downgrade attacks."),
    ("content-security-policy", 25, "Mitigates XSS and unauthorized resource loading."),
    ("x-content-type-options", 15, "Prevents MIME-type sniffing ('nosniff')."),
    ("x-frame-options", 15, "Prevents clickjacking (or use CSP frame-ancestors)."),
    ("referrer-policy", 10, "Controls sensitive URL leakage across origins."),
    ("permissions-policy", 10, "Restricts browser APIs like camera/mic/geolocation."),
    ("cross-origin-opener-policy", 5, "Isolates browsing context from cross-origin popups."),
]


def grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def fetch_headers(url: str, timeout: float) -> dict[str, str]:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "header-audit-cli/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        if exc.code == 405:
            req_get = urllib.request.Request(url, method="GET", headers={"User-Agent": "header-audit-cli/1.0"})
            with urllib.request.urlopen(req_get, timeout=timeout) as resp:
                return {k.lower(): v for k, v in resp.headers.items()}
        return {k.lower(): v for k, v in exc.headers.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP security headers for a URL.")
    parser.add_argument("url", help="Target HTTPS URL (e.g., https://example.com)")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()

    headers = fetch_headers(args.url, args.timeout)
    score = 0
    print(f"Header Audit for {args.url}\n" + "-" * 50)
    for name, weight, hint in EXPECTED:
        value = headers.get(name)
        if value:
            score += weight
            print(f"[PASS +{weight:2}] {name}: {value[:90]}")
        else:
            print(f"[MISS  0] {name} — {hint}")

    print("-" * 50)
    print(f"Score: {score}/100  |  Grade: {grade(score)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
