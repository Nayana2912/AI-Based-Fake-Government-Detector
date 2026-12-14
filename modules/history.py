
"""SQLite scan history with backward-compatible schema migration."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from modules import domain_verifier
from modules.https_checker import uses_https

DB = Path(__file__).resolve().parent.parent / "scan_history.db"

_EXTRA_COLUMNS = (
    ("source", "TEXT DEFAULT 'url'"),
    ("domain_status", "TEXT DEFAULT 'unable_to_verify'"),
    ("result_json", "TEXT DEFAULT ''"),
)


def _ensure_schema(con):
    con.execute(
        "CREATE TABLE IF NOT EXISTS scans("
        "time TEXT DEFAULT (datetime('now','localtime')), "
        "url TEXT, score INTEGER, level TEXT, verdict TEXT)"
    )

    existing = {
        row[1]
        for row in con.execute(
            "PRAGMA table_info(scans)"
        ).fetchall()
    }

    for col_name, col_def in _EXTRA_COLUMNS:
        if col_name not in existing:
            con.execute(
                f"ALTER TABLE scans ADD COLUMN {col_name} {col_def}"
            )


def run(sql, values=()):
    with closing(sqlite3.connect(DB)) as con, con:
        _ensure_schema(con)
        return con.execute(sql, values).fetchall()


def _sanitize_url(raw_url: str) -> str:
    url = raw_url.split("?")[0].split("#")[0]
    parts = url.split("/")

    if len(parts) > 2 and "@" in parts[2]:
        url = url.split("//")[0] + "//" + url.split("@", 1)[1]

    return url


def _snapshot_result(r: dict, clean_url: str) -> str:
    """Serialize non-sensitive scan fields."""

    snapshot = {
        "url": clean_url,
        "keywords": list(r.get("keywords", [])),
        "patterns": list(r.get("patterns", [])),
        "traps": list(r.get("traps", [])),
        "form_labels_count": int(r.get("form_labels_count", 0)),
        "url_flags": list(r.get("url_flags", [])),
        "probability": r.get("probability"),
        "https": bool(r.get("https", False)),
        "score": int(r.get("score", 0)),
        "level": r.get("level", "low"),
        "parts": dict(r.get("parts", {})),
        "has_text": bool(r.get("has_text", False)),
        "title": str(r.get("title", "")),
        "fetched": r.get("fetched"),
        "signals": int(r.get("signals", 0)),
        "verdict": r.get("verdict", "v_unknown"),
        "domain_verified": bool(r.get("domain_verified", False)),
        "verified_domain": str(r.get("verified_domain", "")),
        "portal_name": str(r.get("portal_name", "")),
        "matched_host": str(r.get("matched_host", "")),
        "match_type": str(r.get("match_type", "none")),
        "result_category": str(
            r.get("result_category", "unable_to_verify")
        ),
        "open_allowed": bool(r.get("open_allowed", False)),
        "scan_source": str(r.get("scan_source", "url")),
    }

    return json.dumps(snapshot, ensure_ascii=False)


def save(r):
    clean_url = _sanitize_url(r["url"])

    source = (
        "qr" if r.get("scan_source") == "qr" else "url"
    )

    domain_status = r.get("result_category") or (
        "likely_suspicious"
        if r.get("verdict") == "v_suspicious"
        else "verified_official"
        if r.get("domain_verified")
        else "unable_to_verify"
    )

    payload = _snapshot_result(r, clean_url)

    run(
        "INSERT INTO scans "
        "(url, score, level, verdict, source, domain_status, result_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            clean_url,
            r["score"],
            r["level"],
            r["verdict"],
            source,
            domain_status,
            payload,
        ),
    )


def recent():
    """Preserve original 5-tuple return signature."""

    return run(
        "SELECT time, url, score, level, verdict "
        "FROM scans ORDER BY rowid DESC LIMIT 50"
    )


def recent_entries():
    """Return history entries including unique rowid."""

    rows = run(
        "SELECT rowid, time, url, score, level, verdict, "
        "COALESCE(source, 'url'), "
        "COALESCE(domain_status, 'unable_to_verify') "
        "FROM scans ORDER BY rowid DESC LIMIT 50"
    )

    return [
        {
            "id": row[0],
            "time": row[1],
            "url": row[2],
            "score": row[3],
            "level": row[4],
            "verdict": row[5],
            "source": (
                row[6] if row[6] in ("url", "qr") else "url"
            ),
            "domain_status": (
                row[7]
                if row[7] in (
                    "verified_official",
                    "likely_suspicious",
                    "unable_to_verify",
                )
                else "unable_to_verify"
            ),
        }
        for row in rows
    ]


def get_scan(scan_id: int) -> dict | None:
    """Fetch one scan record by rowid."""

    rows = run(
        "SELECT rowid, time, url, score, level, verdict, "
        "COALESCE(source, 'url'), "
        "COALESCE(domain_status, ''), "
        "COALESCE(result_json, '') "
        "FROM scans WHERE rowid = ?",
        (scan_id,),
    )

    if not rows:
        return None

    (
        rowid,
        time_str,
        url,
        score,
        level,
        verdict_val,
        source,
        domain_status,
        raw_json,
    ) = rows[0]

    if raw_json:
        try:
            data = json.loads(raw_json)

            if isinstance(data, dict):
                data.setdefault("url", url)
                data.setdefault("score", score)
                data.setdefault("level", level)
                data.setdefault("verdict", verdict_val)
                data.setdefault("scan_source", source)

                data["history_id"] = rowid
                data["scanned_at"] = time_str

                return data

        except (ValueError, TypeError):
            pass

    # Fallback for older records.
    d_info = domain_verifier.verify_domain(url)
    category = domain_verifier.classify_result(
        verdict_val,
        d_info,
    )

    return {
        "history_id": rowid,
        "scanned_at": time_str,
        "url": url,
        "keywords": [],
        "patterns": [],
        "traps": [],
        "form_labels_count": 0,
        "url_flags": [],
        "probability": None,
        "https": uses_https(url),
        "score": score,
        "level": level,
        "parts": {},
        "has_text": False,
        "title": "",
        "fetched": None,
        "signals": 0,
        "verdict": verdict_val,
        "domain_verified": d_info["verified"],
        "verified_domain": d_info["verified_domain"],
        "portal_name": d_info["portal_name"],
        "matched_host": d_info["matched_host"],
        "match_type": d_info["match_type"],
        "result_category": category,
        "open_allowed": domain_verifier.is_safe_to_open(
            url,
            d_info,
            category,
        ),
        "scan_source": (
            source if source in ("url", "qr") else "url"
        ),
    }


def delete_scan(scan_id: int) -> bool:
    """Delete only the selected scan using its unique rowid."""

    if scan_id <= 0:
        return False

    with closing(sqlite3.connect(DB)) as con, con:
        _ensure_schema(con)

        cursor = con.execute(
            "DELETE FROM scans WHERE rowid = ?",
            (scan_id,),
        )

        return cursor.rowcount > 0


def clear():
    """Delete all scan history records."""

    run("DELETE FROM scans")
