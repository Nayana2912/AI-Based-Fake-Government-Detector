from urllib.parse import urlparse

TRUSTED = (".gov.in", ".nic.in", ".gov", ".gov.example")  # .gov.example is for the demo only

def url_indicators(url):
    parts = urlparse(url)
    host = (parts.hostname or "").rstrip(".")
    official = host.endswith(TRUSTED)
    checks = {
        "u_ip": host.replace(".", "").isdigit() or ":" in host,
        "u_at": "@" in parts.netloc,
        "u_subdomains": not official and host.count(".") >= 3,
        "u_hyphens": host.count("-") >= 3,
        "u_puny": "xn--" in host or not host.isascii(),
        "u_long": len(url) > 120,
        "u_gov": not official and any(w in host for w in ("gov", "sarkar")),
    }
    return [name for name, hit in checks.items() if hit]

def validate_url(url):
    """Return (is_valid, cleaned_url). The URL is never opened."""
    url = (url or "").strip()
    if not url or len(url) > 2048 or any(c.isspace() for c in url):
        return False, url
    try:
        parts = urlparse(url)
        parts.port  # raises ValueError for a bad port
        host = parts.hostname or ""
    except ValueError:
        return False, url
    ok = (parts.scheme in ("http", "https") and ("." in host or ":" in host)
          and all(host.split(".")) and all(c.isalnum() or c in "-._:" for c in host))
    return ok, url
