"""Official government domain verification against a validated allowlist.

Security notes:
- Never trust a URL just because it uses HTTPS, has a low risk score, or contains
  words like 'gov', 'india', or 'scheme'.
- Every allowlist entry is validated before being accepted.
- Only exact matches and true DNS label subdomains (host == domain or
  host.endswith('.' + domain)) are accepted. Lookalike hosts like
  'india.gov.in.fake.example' or 'fake-india.gov.in' are rejected.
"""
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from modules.https_checker import uses_https
from modules.url_checker import validate_url

ALLOWLIST_PATH = Path(__file__).resolve().parent.parent / "official_domains.json"
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_GOV_SUFFIXES = (".gov.in", ".nic.in")


def validate_allowlist_domain(domain: str, require_gov_suffix: bool = True) -> tuple[bool, str]:
    """Validate and normalise a domain string before adding it to the allowlist."""
    if not isinstance(domain, str):
        return False, ""
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253:
        return False, cleaned
    # Reject schemes, paths, credentials, ports, wildcards, whitespace, or punycode.
    if any(ch in cleaned for ch in ("/", ":", "@", "*", "?", "#")) or any(ch.isspace() for ch in cleaned):
        return False, cleaned
    if not cleaned.isascii() or "xn--" in cleaned:
        return False, cleaned
    try:
        ipaddress.ip_address(cleaned)
        return False, cleaned
    except ValueError:
        pass
    labels = cleaned.split(".")
    if len(labels) < 2 or not all(_LABEL_RE.match(label) for label in labels):
        return False, cleaned
    if require_gov_suffix and not any(cleaned.endswith(sfx) and len(cleaned) > len(sfx) for sfx in _GOV_SUFFIXES):
        return False, cleaned
    return True, cleaned


def build_allowlist(entries) -> dict[str, str]:
    """Build a validated {domain: label} mapping, skipping any invalid entries."""
    verified = {}
    for item in entries:
        if isinstance(item, str):
            raw_domain, name = item, item
        elif isinstance(item, dict):
            raw_domain = item.get("domain", "")
            name = str(item.get("name") or raw_domain).strip()
        else:
            continue
        ok, norm = validate_allowlist_domain(raw_domain, require_gov_suffix=True)
        if ok:
            verified[norm] = name or norm
    return verified


def add_verified_domain(allowlist: dict[str, str], domain: str, name: str = "") -> bool:
    """Validate and add a domain to an allowlist dictionary. Returns True if added."""
    ok, norm = validate_allowlist_domain(domain, require_gov_suffix=True)
    if not ok:
        return False
    allowlist[norm] = (name or norm).strip()
    return True


def load_allowlist(path: Path = ALLOWLIST_PATH) -> dict[str, str]:
    """Load and validate the official domains allowlist from JSON."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = data.get("domains", []) if isinstance(data, dict) else []
        return build_allowlist(entries)
    except (OSError, ValueError, TypeError):
        return {}


OFFICIAL_DOMAINS = load_allowlist()


def _extract_safe_host(url: str) -> tuple[bool, str]:
    """Extract an ASCII hostname without credentials or punycode."""
    ok, cleaned = validate_url(url)
    if not ok:
        return False, ""
    try:
        parts = urlparse(cleaned)
    except ValueError:
        return False, ""
    if "@" in parts.netloc or parts.username or parts.password:
        return False, ""
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host or not host.isascii() or "xn--" in host:
        return False, ""
    return True, host


def verify_domain(url: str, allowlist: dict[str, str] | None = None) -> dict:
    """Check whether URL's host is an exact or subdomain match in the official allowlist."""
    table = allowlist if allowlist is not None else load_allowlist()
    ok, host = _extract_safe_host(url)
    if not ok:
        return {
            "verified": False,
            "verified_domain": "",
            "portal_name": "",
            "matched_host": "",
            "match_type": "none",
        }
    # Match longest allowlist domain first so sevasindhu.karnataka.gov.in beats karnataka.gov.in.
    for official_domain in sorted(table.keys(), key=len, reverse=True):
        if host == official_domain:
            return {
                "verified": True,
                "verified_domain": official_domain,
                "portal_name": table[official_domain],
                "matched_host": host,
                "match_type": "exact",
            }
        if host.endswith("." + official_domain):
            return {
                "verified": True,
                "verified_domain": official_domain,
                "portal_name": table[official_domain],
                "matched_host": host,
                "match_type": "subdomain",
            }
    return {
        "verified": False,
        "verified_domain": "",
        "portal_name": "",
        "matched_host": host,
        "match_type": "none",
    }


def is_safe_to_open(url: str, domain_info: dict | None = None, result_category: str = "") -> bool:
    """Return True only when the URL is verified official, HTTPS, and passes safety checks."""
    if result_category and result_category != "verified_official":
        return False
    info = domain_info if domain_info is not None else verify_domain(url)
    if not info.get("verified"):
        return False
    if not uses_https(url):
        return False
    ok, host = _extract_safe_host(url)
    if not ok or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return True


def classify_result(verdict: str, domain_info: dict) -> str:
    """Map scan verdict + domain verification into the three user-facing categories."""
    if verdict == "v_suspicious":
        return "likely_suspicious"
    if domain_info.get("verified"):
        return "verified_official"
    return "unable_to_verify"
