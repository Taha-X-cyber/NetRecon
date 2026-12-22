"""Basic HTTP(S) metadata and public-file checks."""

import ipaddress
import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .config import USER_AGENT

PUBLIC_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
)


def _format_url_host(hostname: str) -> str:
    candidate = hostname.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        parsed_ip = ipaddress.ip_address(candidate)
        return f"[{parsed_ip}]" if parsed_ip.version == 6 else str(parsed_ip)
    except ValueError:
        return hostname


def _request(url: str, timeout: float) -> dict:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
        },
        method="GET",
    )
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            body = response.read(65536).decode("utf-8", errors="replace")
            return {
                "ok": True,
                "status": response.status,
                "final_url": response.geturl(),
                "headers": dict(response.headers.items()),
                "body": body,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        body = exc.read(8192).decode("utf-8", errors="replace")
        return {
            "ok": False,
            "status": exc.code,
            "final_url": exc.geturl(),
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body": body,
            "error": f"HTTP {exc.code}",
        }
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": "",
            "error": str(exc),
        }


def inspect_web_target(hostname: str, timeout: float = 5.0) -> dict:
    """Inspect HTTPS first, then HTTP; no authentication bypass or exploit tests."""
    url_host = _format_url_host(hostname)
    candidates = [
        f"https://{url_host}/",
        f"http://{url_host}/",
    ]

    response = None
    requested_url = None
    for url in candidates:
        current = _request(url, timeout)
        if current["status"] is not None:
            response, requested_url = current, url
            break
        if url.startswith("http://"):
            response, requested_url = current, url

    headers = response["headers"]
    body = response["body"]

    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    title = (
        re.sub(r"\s+", " ", title_match.group(1)).strip()[:250]
        if title_match else None
    )

    lower_headers = {key.lower(): str(value) for key, value in headers.items()}
    lower_body = body.lower()

    waf_hints = []
    if "cloudflare" in lower_headers.get("server", "").lower() or "cf-ray" in lower_headers:
        waf_hints.append("Cloudflare (indicator)")
    if "sucuri" in lower_headers.get("server", "").lower():
        waf_hints.append("Sucuri (indicator)")
    if "arvan" in lower_headers.get("server", "").lower() or "ar-cache" in lower_headers:
        waf_hints.append("ArvanCloud (indicator)")

    fingerprints = []
    if "wp-content" in lower_body or "wp-includes" in lower_body:
        fingerprints.append("WordPress (possible)")
    if "drupal.settings" in lower_body:
        fingerprints.append("Drupal (possible)")
    if "joomla" in lower_body:
        fingerprints.append("Joomla (possible)")

    public_files = {}
    if response["status"] is None:
        for path in PUBLIC_PATHS:
            public_files[path] = {
                "status": None,
                "available": False,
                "error": response["error"],
            }
    else:
        parsed_final = urlparse(response["final_url"])
        base = f"{parsed_final.scheme}://{parsed_final.netloc}"
        for path in PUBLIC_PATHS:
            check = _request(base + path, timeout)
            public_files[path] = {
                "status": check["status"],
                "available": check["status"] is not None and 200 <= check["status"] < 300,
                "error": check["error"],
            }

    return {
        "requested_url": requested_url,
        "final_url": response["final_url"],
        "status": response["status"],
        "title": title,
        "server": headers.get("Server"),
        "x_powered_by": headers.get("X-Powered-By"),
        "security_headers": {
            name: headers.get(name)
            for name in (
                "Strict-Transport-Security",
                "Content-Security-Policy",
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Referrer-Policy",
                "Permissions-Policy",
            )
        },
        "technology_hints": fingerprints,
        "waf_cdn_hints": waf_hints,
        "public_files": public_files,
        "error": response["error"],
    }
