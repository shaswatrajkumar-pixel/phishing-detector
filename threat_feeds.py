"""Caching and lookup helpers for public phishing threat feeds."""

from __future__ import annotations

import os
import json
import re
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests
from dotenv import load_dotenv

load_dotenv()

OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
FEED_TTL_SECONDS = 6 * 60 * 60
MAX_FEED_BYTES = 20 * 1024 * 1024
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scans.db")
_refresh_lock = threading.Lock()


def canonical_url(value: str) -> str:
    """Canonicalize URL enough for exact feed matching, retaining its path."""
    try:
        parts = urlsplit(value.strip())
        host = (parts.hostname or "").rstrip(".").lower()
        if not host:
            return ""
        port = parts.port
        netloc = host if port in (None, 80 if parts.scheme.lower() == "http" else 443) else f"{host}:{port}"
        path = parts.path.rstrip("/") or "/"
        return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    except (ValueError, TypeError):
        return ""


def domain_from_url(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS threat_feed_urls (
            url TEXT NOT NULL, domain TEXT NOT NULL, source TEXT NOT NULL,
            fetched_at REAL NOT NULL, PRIMARY KEY (url, source)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS feed_status (
            source TEXT PRIMARY KEY, fetched_at REAL NOT NULL, item_count INTEGER NOT NULL,
            last_error TEXT
        )"""
    )
    return conn


def feed_status() -> dict[str, Any]:
    with _db() as conn:
        statuses = {
            row[0]: {"fetched_at": row[1], "item_count": row[2], "last_error": row[3]}
            for row in conn.execute("SELECT source, fetched_at, item_count, last_error FROM feed_status")
        }
        total = conn.execute("SELECT COUNT(DISTINCT url) FROM threat_feed_urls").fetchone()[0]
    return {
        "active_verified_threats": total,
        "openphish": statuses.get("OpenPhish", {"fetched_at": None, "item_count": 0, "last_error": None}),
        "urlhaus": statuses.get("URLhaus", {"fetched_at": None, "item_count": 0, "last_error": None}),
    }


def _download(source: str, url: str) -> list[str]:
    headers = {"User-Agent": "VerifiedPhishingDetector/1.0 (defensive threat feed sync)"}
    if source == "URLhaus":
        auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
        if not auth_key:
            raise ValueError("URLhaus requires a free Auth-Key; configure URLHAUS_AUTH_KEY to enable this feed.")
        headers["Auth-Key"] = auth_key
    content = bytearray()
    with requests.get(
        url,
        timeout=(4, 15),
        headers=headers,
        stream=True,
    ) as response:
        response.raise_for_status()
        for chunk in response.iter_content(65536):
            content.extend(chunk)
            if len(content) > MAX_FEED_BYTES:
                raise ValueError(f"{source} feed exceeds the configured size limit")
    text = bytes(content).decode("utf-8", errors="replace")
    if source == "URLhaus":
        try:
            payload = json.loads(text)
        except ValueError as exc:
            raise ValueError("URLhaus returned invalid JSON.") from exc
        query_status = payload.get("query_status")
        if query_status == "no_results":
            return []
        if query_status != "ok" or not isinstance(payload.get("urls"), list):
            raise ValueError(f"URLhaus returned an unexpected query status: {query_status!r}")
        values: set[str] = set()
        for item in payload["urls"]:
            if item.get("url_status") != "online" or item.get("threat") != "malware_download":
                continue
            normalized = canonical_url(item.get("url", ""))
            if normalized:
                values.add(normalized)
        return sorted(values)
    values: set[str] = set()
    for raw in text.splitlines():
        candidate = raw.strip().strip('"')
        if not candidate or candidate.startswith("#"):
            continue
        match = re.search(r"https?://[^\s,\"']+", candidate, re.IGNORECASE)
        if not match:
            continue
        normalized = canonical_url(match.group(0))
        if normalized:
            values.add(normalized)
    return sorted(values)


def refresh_feeds(force: bool = False) -> dict[str, Any]:
    """Refresh available feeds; successful sources are atomically replaced."""
    if not _refresh_lock.acquire(blocking=False):
        return {"updated": False, "reason": "refresh_already_running", **feed_status()}
    errors: dict[str, str] = {}
    updated: dict[str, int] = {}
    try:
        status = feed_status()
        now = time.time()
        sources = (("OpenPhish", OPENPHISH_URL), ("URLhaus", URLHAUS_URL))
        for source, url in sources:
            previous = status[source.lower()]
            if not force and previous["fetched_at"] and now - previous["fetched_at"] < FEED_TTL_SECONDS:
                continue
            try:
                urls = _download(source, url)
                fetched_at = time.time()
                with _db() as conn:
                    conn.execute("DELETE FROM threat_feed_urls WHERE source = ?", (source,))
                    conn.executemany(
                        "INSERT OR IGNORE INTO threat_feed_urls(url, domain, source, fetched_at) VALUES (?, ?, ?, ?)",
                        [(item, domain_from_url(item), source, fetched_at) for item in urls],
                    )
                    conn.execute(
                        """INSERT INTO feed_status(source, fetched_at, item_count, last_error)
                           VALUES (?, ?, ?, NULL)
                           ON CONFLICT(source) DO UPDATE SET fetched_at=excluded.fetched_at,
                           item_count=excluded.item_count, last_error=NULL""",
                        (source, fetched_at, len(urls)),
                    )
                updated[source] = len(urls)
            except (requests.RequestException, UnicodeError, ValueError, sqlite3.Error) as exc:
                errors[source] = f"{type(exc).__name__}: {exc}"[:300]
                with _db() as conn:
                    conn.execute(
                        """INSERT INTO feed_status(source, fetched_at, item_count, last_error)
                           VALUES (?, 0, 0, ?)
                           ON CONFLICT(source) DO UPDATE SET last_error=excluded.last_error""",
                        (source, errors[source]),
                    )
        return {
            "updated": bool(updated),
            "updated_sources": updated,
            "errors": errors,
            **feed_status(),
        }
    finally:
        _refresh_lock.release()


def lookup(value: str) -> list[dict[str, str]]:
    """Return exact URL and domain-level feed matches."""
    url = canonical_url(value)
    domain = domain_from_url(value)
    if not url or not domain:
        return []
    with _db() as conn:
        rows = conn.execute(
            """SELECT source, url, domain FROM threat_feed_urls
               WHERE url = ? OR domain = ? ORDER BY source""",
            (url, domain),
        ).fetchall()
    return [{"source": row[0], "matched_url": row[1], "matched_domain": row[2]} for row in rows]


def verify_google_safe_browsing(url: str) -> dict[str, Any]:
    key = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "").strip()
    if not key:
        return {"configured": False, "checked": False, "matches": [], "error": None}
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    payload = {
        "client": {"clientId": "verified-phishing-detector", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        response = requests.post(endpoint, params={"key": key}, json=payload, timeout=(3, 5))
        response.raise_for_status()
        data = response.json()
        return {"configured": True, "checked": True, "matches": data.get("matches", []), "error": None}
    except (requests.RequestException, ValueError) as exc:
        return {"configured": True, "checked": False, "matches": [], "error": f"{type(exc).__name__}: {exc}"[:200]}


def verify_virustotal(url: str) -> dict[str, Any]:
    key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not key:
        return {"configured": False, "checked": False, "stats": None, "permalink": None, "error": None}
    import base64

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": key},
            timeout=(3, 6),
        )
        if response.status_code == 404:
            return {
                "configured": True, "checked": True, "stats": None, "permalink": None,
                "error": "URL has no existing VirusTotal report; URL submission is not enabled.",
            }
        response.raise_for_status()
        data = response.json().get("data", {})
        attributes = data.get("attributes", {})
        return {
            "configured": True,
            "checked": True,
            "stats": attributes.get("last_analysis_stats"),
            "permalink": f"https://www.virustotal.com/gui/url/{url_id}",
            "error": None,
        }
    except (requests.RequestException, ValueError) as exc:
        return {"configured": True, "checked": False, "stats": None, "permalink": None, "error": f"{type(exc).__name__}: {exc}"[:200]}
