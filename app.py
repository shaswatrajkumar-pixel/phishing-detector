"""FastAPI application for the Verified Multi-Engine Phishing Detector."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from fastapi import Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

import scanner
import threat_feeds

load_dotenv()
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("phishing_detector")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "scans.db")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))
_scheduler_started = False


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            verdict TEXT NOT NULL,
            threat_score INTEGER NOT NULL,
            verified INTEGER NOT NULL,
            scanned_at TEXT NOT NULL,
            result_json TEXT NOT NULL
        )"""
    )
    return conn


def _save_result(result: dict[str, Any]) -> dict[str, Any]:
    with _db() as conn:
        cursor = conn.execute(
            """INSERT INTO scans(url, verdict, threat_score, verified, scanned_at, result_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                result["url"], result["verdict"], result["threat_score"], int(result["verified"]),
                result["scanned_at"], json.dumps(result, ensure_ascii=False),
            ),
        )
        result["scan_id"] = cursor.lastrowid
    return result


def _scan_and_save(url: str) -> dict[str, Any]:
    return _save_result(scanner.scan_url(url))


def _bulk_scan_error(exc: Exception) -> str:
    detail = str(exc).strip()
    for key_name in ("GOOGLE_SAFE_BROWSING_KEY", "VIRUSTOTAL_API_KEY", "URLHAUS_AUTH_KEY"):
        secret = os.getenv(key_name, "").strip()
        if secret:
            detail = detail.replace(secret, "[redacted]")
    detail = re.sub(r"(?i)([?&](?:key|api_key|token)=)[^&\s]+", r"\1[redacted]", detail)
    detail = re.sub(r"(?i)(Auth-Key:\s*)\S+", r"\1[redacted]", detail)
    message = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    return message[:500]


def _feed_scheduler() -> None:
    while True:
        try:
            refresh = threat_feeds.refresh_feeds()
            logger.info("Threat-feed refresh completed: %s", refresh.get("updated_sources", {}))
        except Exception:
            logger.exception("Unexpected threat-feed refresh failure")
        threading.Event().wait(60 * 60)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _scheduler_started
    _db().close()
    if not _scheduler_started:
        threading.Thread(target=_feed_scheduler, name="threat-feed-scheduler", daemon=True).start()
        _scheduler_started = True
    yield


app = FastAPI(
    title="Verified Multi-Engine Phishing Website Detector",
    version="1.0.0",
    description="Defensive, public-destination URL reputation and behavior analysis.",
    lifespan=lifespan,
)


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class BulkScanRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=10)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"request": request},
    )


@app.post("/api/scan")
async def scan_endpoint(payload: ScanRequest) -> dict[str, Any]:
    try:
        return await run_in_threadpool(_scan_and_save, payload.url)
    except scanner.UnsafeTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Scan failed")
        raise HTTPException(status_code=502, detail=f"Scan failed ({type(exc).__name__}). Check server logs.") from exc


@app.post("/api/bulk-scan")
async def bulk_scan_endpoint(payload: BulkScanRequest) -> dict[str, Any]:
    semaphore = asyncio.Semaphore(3)

    async def run_one(url: str) -> dict[str, Any]:
        async with semaphore:
            try:
                return await run_in_threadpool(_scan_and_save, url)
            except scanner.UnsafeTarget as exc:
                return {"url": url, "error": str(exc), "status_code": 400}
            except ValueError as exc:
                return {"url": url, "error": str(exc), "status_code": 422}
            except Exception as exc:
                logger.exception("Bulk scan failed for one URL")
                return {"url": url, "error": _bulk_scan_error(exc), "status_code": 502}

    results = await asyncio.gather(*(run_one(url) for url in payload.urls))
    return {
        "results": results,
        "total": len(results),
        "successful": sum("scan_id" in item for item in results),
        "failed": sum("scan_id" not in item for item in results),
    }


@app.post("/api/refresh-feeds")
async def refresh_feeds_endpoint() -> dict[str, Any]:
    return await run_in_threadpool(threat_feeds.refresh_feeds, True)


@app.get("/api/history")
async def history_endpoint(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, url, verdict, threat_score, verified, scanned_at FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {
        "scans": [
            {
                "scan_id": row["id"], "url": row["url"], "verdict": row["verdict"],
                "threat_score": row["threat_score"], "verified": bool(row["verified"]),
                "scanned_at": row["scanned_at"],
            }
            for row in rows
        ]
    }


@app.get("/api/export/{scan_id}")
async def export_endpoint(
    scan_id: int,
    format: str = Query(default="json", pattern="^(json|text)$"),
) -> Response:
    with _db() as conn:
        row = conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    report = json.loads(row["result_json"])
    if format == "text":
        lines = [
            "VERIFIED MULTI-ENGINE PHISHING DETECTOR — FORENSIC REPORT",
            f"Scan ID: {scan_id}",
            f"Scanned at: {report.get('scanned_at', 'unknown')}",
            f"URL: {report.get('url', '')}",
            f"Final URL: {report.get('final_url', '')}",
            f"Verdict: {report.get('verdict', '')}",
            f"Threat score: {report.get('threat_score', 0)}/100",
            f"Verified: {report.get('verified', False)}",
            f"Verification sources: {', '.join(report.get('verification_sources', [])) or 'None'}",
            "",
            "Redirect chain:",
            *[f"  {index + 1}. {url}" for index, url in enumerate(report.get("redirect_chain", []))],
            "",
            "Evidence:",
            *[f"  [{item.get('severity', '').upper()}] {item.get('layer', '')}: {item.get('message', '')}" for item in report.get("evidence", [])],
            "",
            "Notice: A no-known-threat result is not proof of safety.",
        ]
        return Response(
            content="\n".join(lines),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="forensic-report-{scan_id}.txt"'},
        )
    return Response(
        content=json.dumps(report, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="forensic-report-{scan_id}.json"'},
    )


@app.get("/api/status")
async def status_endpoint() -> dict[str, Any]:
    return {
        "feeds": threat_feeds.feed_status(),
        "apis": {
            "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_KEY", "").strip()),
            "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip()),
            "urlhaus_auth_key": bool(os.getenv("URLHAUS_AUTH_KEY", "").strip()),
        },
        "server_time": datetime.now(timezone.utc).isoformat(),
    }
