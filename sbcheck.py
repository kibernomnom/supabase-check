#!/usr/bin/env python3
"""Passive Supabase exposure check. Run only against apps you own or may test in writing."""
import argparse
import asyncio
import base64
import json
import re
import sys
from urllib.parse import urljoin, urlparse

import httpx

SCRIPT_RE = re.compile(r"""<(?:script|link)[^>]+(?:src|href)=["']([^"']+\.js[^"']*)["']""", re.I)
URL_RE = re.compile(r"https://[a-z0-9]{20}\.supabase\.co")
JWT_RE = re.compile(r"eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+")
NEW_KEY_RE = re.compile(r"sb_(?:publishable|secret)_[\w-]{20,}")
TABLE_RE = re.compile(r"""\.from\(\s*["'`]([A-Za-z_]\w*)["'`]\s*\)""")


def jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("role")
    except (ValueError, IndexError, AttributeError):
        return None


async def fetch(client: httpx.AsyncClient, url: str) -> str:
    try:
        r = await client.get(url, follow_redirects=True)
        r.raise_for_status()
        return r.text
    except httpx.HTTPError as e:
        print(f"skip {url}: {e!r}", file=sys.stderr)
        return ""


async def collect(client: httpx.AsyncClient, site: str) -> str:
    html = await fetch(client, site)
    host = urlparse(site).netloc
    scripts = {urljoin(site, s) for s in SCRIPT_RE.findall(html)}
    own = [s for s in scripts if urlparse(s).netloc == host]
    bodies = await asyncio.gather(*(fetch(client, s) for s in own[:50]))
    return "\n".join([html, *bodies])


async def row_count(client: httpx.AsyncClient, base: str, key: str, table: str) -> int | None:
    """HEAD request: returns the number of rows visible to the key, no data is downloaded."""
    headers = {"apikey": key, "Prefer": "count=exact"}
    if key.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {key}"
    try:
        r = await client.head(f"{base}/rest/v1/{table}", params={"select": "*"}, headers=headers)
    except httpx.HTTPError as e:
        print(f"skip {table}: {e!r}", file=sys.stderr)
        return None
    if r.status_code in (401, 403):
        return 0  # access denied: nothing is visible to this key
    if not r.is_success:
        print(f"skip {table}: HTTP {r.status_code}", file=sys.stderr)
        return None
    total = r.headers.get("content-range", "").rpartition("/")[2]
    return int(total) if total.isdigit() else None


async def scan(site: str, extra_tables: list[str]) -> str:
    async with httpx.AsyncClient(timeout=15) as client:
        code = await collect(client, site)
        if not code.strip():
            raise SystemExit("Could not load the site.")

        keys = set(JWT_RE.findall(code)) | set(NEW_KEY_RE.findall(code))
        secret = [k for k in keys if k.startswith("sb_secret_") or jwt_role(k) == "service_role"]
        public = [k for k in keys if k.startswith("sb_publishable_") or jwt_role(k) == "anon"]
        bases = sorted(set(URL_RE.findall(code)))
        tables = sorted(set(TABLE_RE.findall(code)) | set(extra_tables))

        report = [f"# Security check: {site}", ""]
        if secret:
            report += ["## CRITICAL: secret key in frontend code",
                       "Rotate it now and move all privileged calls to the server.", ""]
        if not bases or not public:
            report.append("No Supabase URL and public key found; tables were not checked.")
            return "\n".join(report)

        for base in bases:
            counts = await asyncio.gather(*(row_count(client, base, public[0], t) for t in tables))
            exposed = [(t, n) for t, n in zip(tables, counts) if n]
            report += [f"## Project {base}", f"Tables checked: {len(tables)}", ""]
            failed = [t for t, n in zip(tables, counts) if n is None]
            if failed or not tables:
                report += [f"**NOT CHECKED:** {', '.join(failed) or 'no table names found'}. "
                           "This is not a clean result.", ""]
            if not exposed:
                if tables and not failed:
                    report.append("No rows readable without login in the checked tables.")
                continue
            report += ["| Table | Rows readable without login |", "|---|---|"]
            report += [f"| {t} | {n} |" for t, n in exposed]
            report += ["", "If this data is not meant to be public, enable RLS and add per-user policies:",
                       "```sql"]
            report += [f"alter table public.{t} enable row level security;" for t, _ in exposed]
            report.append("```")
        return "\n".join(report)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("site", help="https://your-app.example")
    p.add_argument("--authorized", action="store_true", help="confirm you have permission")
    p.add_argument("--tables", nargs="*", default=[], help="extra table names")
    p.add_argument("-o", "--output", default="report.md")
    a = p.parse_args()
    if not a.authorized:
        p.error("--authorized is required")
    report = asyncio.run(scan(a.site, a.tables))
    with open(a.output, "w", encoding="utf-8") as f:
        f.write(report + "\n")
    print(report)


if __name__ == "__main__":
    main()
