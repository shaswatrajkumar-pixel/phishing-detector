"""Seven-layer defensive URL analysis with public-network-only fetch controls."""

from __future__ import annotations

import ipaddress
import http.client
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import dns.exception
import dns.resolver
import whois
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.x509.oid import NameOID

import ml_engine
import threat_feeds

MAX_HTML_BYTES = 1_000_000
MAX_REDIRECTS = 5
REQUEST_TIMEOUT = (2.5, 5)
_WHOIS_SLOTS = threading.BoundedSemaphore(4)
OFFICIAL_BRANDS = {
    "google": "google.com", "microsoft": "microsoft.com", "apple": "apple.com",
    "paypal": "paypal.com", "amazon": "amazon.com", "netflix": "netflix.com",
    "sbi": "onlinesbi.sbi", "hdfc": "hdfcbank.com", "icici": "icicibank.com",
    "paytm": "paytm.com", "phonepe": "phonepe.com", "upi": "npci.org.in",
    "irctc": "irctc.co.in", "flipkart": "flipkart.com", "instagram": "instagram.com",
    "facebook": "facebook.com",
}


class UnsafeTarget(ValueError):
    pass


def normalize_url(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ValueError("URL is required.")
    if len(value) > 2048:
        raise ValueError("URL must be 2048 characters or fewer.")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
        if not parts.hostname or parts.username is not None or parts.password is not None:
            raise ValueError("Provide a valid URL without embedded credentials.")
        port = parts.port
        default_port = 443 if parts.scheme.lower() == "https" else 80
        if port is not None and port != default_port:
            raise ValueError("Only standard HTTP and HTTPS ports are supported.")
        hostname = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if not hostname:
            raise ValueError("URL must include a valid hostname.")
        netloc = f"[{hostname}]" if ":" in hostname else hostname
        if port:
            netloc = f"{netloc}:{port}"
        path = parts.path or "/"
        return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))
    except (UnicodeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith(("Only ", "Provide ", "URL must")):
            raise
        raise ValueError("Provide a valid HTTP or HTTPS URL.") from exc


def _resolve_public(host: str) -> list[str]:
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addresses = sorted({entry[4][0] for entry in answers})
        except socket.gaierror as exc:
            raise UnsafeTarget(f"Hostname could not be resolved: {exc}") from exc
    if not addresses:
        raise UnsafeTarget("Hostname resolved to no addresses.")
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if not ip.is_global:
            raise UnsafeTarget("Private, local, reserved, and non-public IP destinations are not scannable.")
    return addresses


def _dns_intelligence(host: str) -> dict[str, Any]:
    report: dict[str, Any] = {"a": [], "mx": [], "ns": [], "errors": []}
    try:
        ipaddress.ip_address(host)
        report["a"] = [host]
        report["errors"].append("DNS record queries skipped for IP literal.")
        return report
    except ValueError:
        pass
    resolver = dns.resolver.Resolver()
    resolver.timeout = 1.5
    resolver.lifetime = 2.5
    for record in ("A", "MX", "NS"):
        try:
            answers = resolver.resolve(host, record, raise_on_no_answer=False)
            if answers.rrset:
                report[record.lower()] = [str(item).rstrip(".") for item in answers]
        except (dns.exception.DNSException, OSError) as exc:
            report["errors"].append(f"{record}: {type(exc).__name__}")
    return report


def _whois_age(host: str) -> dict[str, Any]:
    report: dict[str, Any] = {"creation_date": None, "age_days": None, "status": "unavailable"}
    try:
        ipaddress.ip_address(host)
        report["status"] = "not_applicable_ip"
        return report
    except ValueError:
        pass
    if not _WHOIS_SLOTS.acquire(blocking=False):
        report["status"] = "busy"
        return report
    result: dict[str, Any] = {}
    finished = threading.Event()

    def query() -> None:
        try:
            data = whois.whois(host)
            created = data.creation_date
            if isinstance(created, list):
                created = next((item for item in created if item is not None), None)
            result["created"] = created
        except Exception as exc:
            result["error"] = type(exc).__name__
        finally:
            _WHOIS_SLOTS.release()
            finished.set()

    threading.Thread(target=query, name="whois-lookup", daemon=True).start()
    if not finished.wait(3.0):
        report["status"] = "timeout"
        return report
    created = result.get("created")
    if not created:
        report["status"] = result.get("error", "not_found")
        return report
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    age = max(0, (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days)
    report.update({"creation_date": created.isoformat(), "age_days": age, "status": "available"})
    return report


def _certificate_hostname_matches(host: str, dns_names: list[str], ip_names: list[str], common_name: str | None) -> bool:
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        candidates = dns_names or ([common_name] if common_name else [])
        normalized_host = host.lower().rstrip(".")
        for candidate in candidates:
            if not candidate:
                continue
            candidate = candidate.lower().rstrip(".")
            if candidate.startswith("*.") and "*" not in candidate[2:]:
                suffix = "." + candidate[2:].encode("idna").decode("ascii").lower()
                if normalized_host.endswith(suffix) and normalized_host.count(".") == suffix.count("."):
                    return True
            elif "*" not in candidate:
                pattern = candidate.encode("idna").decode("ascii").lower()
                if normalized_host == pattern:
                    return True
        return False
    for candidate in ip_names:
        try:
            if target_ip == ipaddress.ip_address(candidate):
                return True
        except ValueError:
            continue
    return False


def _certificate(host: str, addresses: list[str], port: int = 443) -> dict[str, Any]:
    report: dict[str, Any] = {
        "checked": False, "issuer": None, "subject_cn": None, "sans": [],
        "not_before": None, "not_after": None, "valid": None, "self_signed": None,
        "hostname_match": None, "trusted": None, "error": None,
    }
    try:
        trusted = True
        try:
            context = ssl.create_default_context()
            with socket.create_connection((addresses[0], port), timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname=host) as sock:
                    der_cert = sock.getpeercert(binary_form=True)
        except ssl.SSLCertVerificationError as exc:
            trusted = False
            report["error"] = f"{type(exc).__name__}: {str(exc)[:140]}"
            context = ssl._create_unverified_context()
            with socket.create_connection((addresses[0], port), timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname=host) as sock:
                    der_cert = sock.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der_cert)
        common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        organizations = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        issuer_names = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        sans: list[str] = []
        dns_sans: list[str] = []
        ip_sans: list[str] = []
        has_san = False
        try:
            san_extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            has_san = True
            dns_sans = san_extension.value.get_values_for_type(x509.DNSName)
            ip_sans = [str(item) for item in san_extension.value.get_values_for_type(x509.IPAddress)]
            sans = list(dns_sans) + [str(item) for item in ip_sans]
        except x509.ExtensionNotFound:
            pass
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        now = datetime.now(timezone.utc)
        hostname_match = _certificate_hostname_matches(
            host, dns_sans if has_san else [], ip_sans if has_san else [],
            None if has_san or not common_names else common_names[0].value,
        )
        self_signed = cert.issuer == cert.subject
        date_valid = not_before <= now <= not_after
        report.update({
            "checked": True,
            "issuer": (organizations or issuer_names)[0].value if organizations or issuer_names else None,
            "subject_cn": common_names[0].value if common_names else None,
            "sans": sans[:30],
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "self_signed": self_signed,
            "hostname_match": hostname_match,
            "trusted": trusted,
            "date_valid": date_valid,
            "valid": bool(trusted and not self_signed and hostname_match and date_valid),
        })
    except (OSError, ssl.SSLError, ValueError) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"[:180]
    return report


def _fetch_document(url: str) -> tuple[str | None, str, list[str], str | None]:
    current = url
    chain = [url]
    for hop in range(MAX_REDIRECTS + 1):
        parts = urlsplit(current)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        raw: socket.socket | None = None
        try:
            addresses = _resolve_public(host)
            raw = socket.create_connection((addresses[0], port), timeout=REQUEST_TIMEOUT[1])
            raw.settimeout(REQUEST_TIMEOUT[1])
            if parts.scheme == "https":
                raw = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
            if parts.query:
                path += "?" + quote(parts.query, safe="=&?/:@!$'()*+,;%-._~")
            display_host = f"[{host}]" if ":" in host else host
            default_port = 443 if parts.scheme == "https" else 80
            host_header = display_host if port == default_port else f"{display_host}:{port}"
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
                "User-Agent: Mozilla/5.0 (compatible; VerifiedPhishingDetector/1.0)\r\n"
                "Accept: text/html,application/xhtml+xml\r\nAccept-Encoding: identity\r\n"
                "Connection: close\r\n\r\n"
            )
            raw.sendall(request.encode("ascii"))
            response = http.client.HTTPResponse(raw)
            response.begin()
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not location:
                    return None, current, chain, "Redirect response had no Location header."
                if hop >= MAX_REDIRECTS:
                    return None, current, chain, "Maximum redirect count reached."
                current = normalize_url(urljoin(current, location))
                chain.append(current)
                continue
            if response.status < 200 or response.status >= 300:
                return None, current, chain, f"HTTP response status {response.status}."
            content_type = (response.getheader("Content-Type") or "").lower()
            if "html" not in content_type and "xhtml" not in content_type:
                return None, current, chain, f"Destination is not HTML ({content_type or 'unknown content type'})."
            body = bytearray()
            while len(body) <= MAX_HTML_BYTES:
                chunk = response.read(min(16384, MAX_HTML_BYTES + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            if len(body) > MAX_HTML_BYTES:
                return None, current, chain, "HTML response exceeded the 1 MB inspection limit."
            charset = response.headers.get_content_charset() or "utf-8"
            return body.decode(charset, errors="replace"), current, chain, None
        except (http.client.HTTPException, OSError, UnicodeError, UnsafeTarget, ValueError, ssl.SSLError) as exc:
            return None, current, chain, f"{type(exc).__name__}: {str(exc)[:160]}"
        finally:
            if raw is not None:
                raw.close()
    return None, current, chain, "Maximum redirect count reached."


def _dom_forensics(html: str | None, final_url: str) -> dict[str, Any]:
    report: dict[str, Any] = {
        "fetched": html is not None, "password_inputs": 0, "payment_inputs": 0,
        "external_forms": [], "hidden_iframes": 0, "obfuscated_js": [],
        "external_favicon": False, "error": None,
    }
    if html is None:
        report["error"] = "HTML unavailable or deliberately not fetched."
        return report
    soup = BeautifulSoup(html, "html.parser")
    target_host = (urlsplit(final_url).hostname or "").lower()
    report["password_inputs"] = len(soup.select('input[type="password" i]'))
    report["payment_inputs"] = len(soup.select(
        'input[autocomplete*="cc-" i], input[name*="card" i], input[name*="cvv" i], input[name*="credit" i]'
    ))
    for form in soup.find_all("form"):
        action = form.get("action", "").strip()
        if action and urlsplit(urljoin(final_url, action)).hostname and (urlsplit(urljoin(final_url, action)).hostname or "").lower() != target_host:
            report["external_forms"].append(urljoin(final_url, action)[:300])
    for iframe in soup.find_all("iframe"):
        style = (iframe.get("style") or "").replace(" ", "").lower()
        if iframe.get("hidden") is not None or iframe.get("width") == "0" or iframe.get("height") == "0" or "display:none" in style or "visibility:hidden" in style:
            report["hidden_iframes"] += 1
    scripts = " ".join(tag.get_text(" ", strip=True) for tag in soup.find_all("script"))
    report["obfuscated_js"] = [token for token, pattern in (("eval", r"\beval\s*\("), ("atob", r"\batob\s*\("), ("Function", r"\bnew\s+Function\b")) if re.search(pattern, scripts)]
    favicon = soup.find("link", rel=re.compile("icon", re.I))
    if favicon and favicon.get("href"):
        icon_host = urlsplit(urljoin(final_url, favicon["href"])).hostname or ""
        report["external_favicon"] = icon_host.lower() != target_host
    return report


def _brand_evidence(host: str) -> list[str]:
    labels = host.lower().split(".")
    brand_tokens = [token for label in labels[:-1] for token in label.split("-") if token]
    evidence: list[str] = []
    for brand, official_domain in OFFICIAL_BRANDS.items():
        if host == official_domain or host.endswith("." + official_domain):
            continue
        distance = min((_levenshtein_distance(brand, token) for token in brand_tokens), default=len(brand))
        max_typo_distance = max(1, len(brand) // 5)
        keyword_match = brand in host or brand in host.replace("-", "")
        if not keyword_match and distance > max_typo_distance:
            continue
        similarity = 1 - distance / max(len(brand), 1)
        evidence.append(
            f"Brand-like hostname resembles '{brand}' but is not on {official_domain}"
            + f" (closest-label Levenshtein distance {distance}, similarity {similarity:.0%})."
        )
    return evidence


def _levenshtein_distance(left: str, right: str) -> int:
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, start=1):
        current = [row]
        for column, right_char in enumerate(right, start=1):
            current.append(min(
                current[-1] + 1,
                previous[column] + 1,
                previous[column - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


def scan_url(raw_url: str) -> dict[str, Any]:
    url = normalize_url(raw_url)
    parts = urlsplit(url)
    host = parts.hostname or ""
    evidence: list[dict[str, str]] = []
    layers: dict[str, Any] = {}

    feed_matches = threat_feeds.lookup(url)
    if feed_matches:
        matched_sources = sorted({item["source"] for item in feed_matches})
        phishing_verified = "OpenPhish" in matched_sources
        verdict = "VERIFIED PHISHING" if phishing_verified else "VERIFIED MALICIOUS"
        return {
            "url": url, "final_url": url, "redirect_chain": [url], "host": host,
            "verdict": verdict, "threat_score": 100, "verified": True,
            "verification_sources": matched_sources,
            "evidence": [{"severity": "critical", "layer": "Threat feeds", "message": f"Exact URL/domain matched verified {item['source']} feed entry: {item['matched_url']}"} for item in feed_matches],
            "layers": {
                "threat_feeds": {"matches": feed_matches},
                "apis": {"google_safe_browsing": {"checked": False, "reason": "Stopped after verified feed match"}, "virustotal": {"checked": False, "reason": "Stopped after verified feed match"}},
                "domain": {"dns": {"a": [], "mx": [], "ns": [], "errors": []}, "whois": {"status": "not_checked"}},
                "tls": {"checked": False, "reason": "Stopped after verified feed match"},
                "lexical": ml_engine.extract_features(url),
                "dom": {"fetched": False, "error": "Stopped after verified feed match"},
                "ml": {"probability": None, "percent": None, "model": "Not run after verified feed match"},
            },
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        }

    addresses = _resolve_public(host)
    layers["threat_feeds"] = {"matches": [], "status": threat_feeds.feed_status()}
    if not threat_feeds.feed_status().get("openphish", {}).get("fetched_at") or not threat_feeds.feed_status().get("urlhaus", {}).get("fetched_at"):
        evidence.append({"severity": "info", "layer": "Threat feeds", "message": "One or more threat feeds have not completed an initial refresh."})

    with ThreadPoolExecutor(max_workers=2) as pool:
        google_future = pool.submit(threat_feeds.verify_google_safe_browsing, url)
        vt_future = pool.submit(threat_feeds.verify_virustotal, url)
        google = google_future.result()
        virustotal = vt_future.result()
    google_matches = google.get("matches") or []
    google_phishing = any(item.get("threatType") == "SOCIAL_ENGINEERING" for item in google_matches)
    google_malicious = bool(google_matches) and not google_phishing
    vt_malicious = bool((virustotal.get("stats") or {}).get("malicious", 0))
    api_matches = bool(google_matches) or vt_malicious
    layers["apis"] = {"google_safe_browsing": google, "virustotal": virustotal}
    verification_sources: list[str] = []
    if google_matches:
        verification_sources.append("Google Safe Browsing")
        evidence.append({"severity": "critical", "layer": "Cloud verification", "message": f"Google Safe Browsing returned {len(google_matches)} threat match(es)."})
    vt_stats = virustotal.get("stats") or {}
    if virustotal.get("checked") and vt_malicious:
        verification_sources.append("VirusTotal")
        evidence.append({"severity": "critical", "layer": "Cloud verification", "message": f"VirusTotal reports {vt_stats['malicious']} malicious detection(s) out of {sum(vt_stats.values())} engines."})

    features = ml_engine.extract_features(url)
    lexical_flags: list[str] = []
    if len(url) > 100:
        lexical_flags.append(f"Unusually long URL ({len(url)} characters).")
    if "@" in url:
        lexical_flags.append("Contains @ userinfo delimiter that can disguise the destination.")
    if features["uses_ip"]:
        lexical_flags.append("Uses an IP address instead of a domain name.")
    if len(host.split(".")) > 4:
        lexical_flags.append("Hostname has an unusually deep subdomain chain.")
    if features["risky_tld"]:
        lexical_flags.append("Uses a high-risk top-level domain.")
    if features["has_punycode"]:
        lexical_flags.append("Hostname contains punycode, which can be used for lookalike domains.")
    if features["has_hex_escape"]:
        lexical_flags.append("URL contains percent-encoded characters.")
    if features["shortener"]:
        lexical_flags.append("Uses a known URL-shortening service.")
    if features["entropy"] > 0.55:
        lexical_flags.append("URL has high character entropy.")
    layers["lexical"] = {"features": features, "flags": lexical_flags}
    for message in lexical_flags:
        evidence.append({"severity": "medium", "layer": "URL lexical analysis", "message": message})

    brand_flags = _brand_evidence(host)
    layers["brand_spoofing"] = {"flags": brand_flags}
    for message in brand_flags:
        evidence.append({"severity": "high", "layer": "Brand spoofing", "message": message})

    dns_data = _dns_intelligence(host)
    whois_data = _whois_age(host)
    layers["domain"] = {"dns": dns_data, "whois": whois_data, "resolved_ips": addresses}
    if whois_data.get("age_days") is not None:
        age = whois_data["age_days"]
        if age < 30:
            evidence.append({"severity": "critical", "layer": "Domain intelligence", "message": f"Domain was created {age} days ago (<30 days)."})
        elif age < 180:
            evidence.append({"severity": "medium", "layer": "Domain intelligence", "message": f"Domain was created {age} days ago (<180 days)."})
    if not dns_data["mx"]:
        evidence.append({"severity": "info", "layer": "Domain intelligence", "message": "No MX record observed; this alone is not proof of abuse."})

    if parts.scheme == "https":
        tls = _certificate(host, addresses, parts.port or 443)
        if tls.get("valid") is False:
            reasons = [
                label for condition, label in (
                    (tls.get("self_signed"), "self-signed"),
                    (tls.get("hostname_match") is False, "hostname mismatch"),
                    (tls.get("trusted") is False, "untrusted issuer or invalid certificate"),
                    (tls.get("date_valid") is False, "outside its validity window"),
                ) if condition
            ]
            evidence.append({"severity": "high", "layer": "TLS certificate", "message": f"TLS certificate is invalid: {', '.join(reasons) or tls.get('error') or 'could not be validated'}."})
    else:
        tls = {"checked": False, "valid": False, "reason": "Target URL uses HTTP and has no HTTPS certificate.", "error": None}
        evidence.append({"severity": "medium", "layer": "TLS certificate", "message": "Target URL uses unencrypted HTTP."})
    layers["tls"] = tls

    html, final_url, redirects, fetch_error = _fetch_document(url)
    dom = _dom_forensics(html, final_url)
    if fetch_error:
        dom["error"] = fetch_error
    layers["dom"] = dom
    final_host = (urlsplit(final_url).hostname or "").lower()
    if final_host != host:
        # A redirect to a new host is inspected only after public-address validation.
        evidence.append({"severity": "info", "layer": "Redirect analysis", "message": f"Redirected to a different host: {final_host}."})
    for field, severity, label in (
        ("password_inputs", "medium", "Password input"),
        ("payment_inputs", "high", "Payment-card input"),
        ("hidden_iframes", "high", "Hidden iframe"),
        ("external_forms", "high", "Cross-domain form"),
    ):
        value = dom.get(field)
        count = len(value) if isinstance(value, list) else int(value or 0)
        if count:
            evidence.append({"severity": severity, "layer": "DOM forensics", "message": f"{label} indicator(s) detected: {count}."})
    if dom.get("obfuscated_js"):
        evidence.append({"severity": "medium", "layer": "DOM forensics", "message": f"Potentially obfuscating JavaScript patterns detected: {', '.join(dom['obfuscated_js'])}."})
    if dom.get("external_favicon"):
        evidence.append({"severity": "low", "layer": "DOM forensics", "message": "Favicon is hosted on a different domain."})

    model_result = ml_engine.predict(url)
    layers["ml"] = model_result
    if model_result["percent"] >= 65:
        evidence.append({"severity": "medium", "layer": "ML classifier", "message": f"Local ensemble raised a {model_result['percent']}% phishing-pattern score; this is a heuristic, not a verified finding."})

    weights = {"critical": 35, "high": 18, "medium": 8, "low": 3, "info": 0}
    rule_score = min(95, sum(weights[item["severity"]] for item in evidence))
    score = max(rule_score, round(model_result["percent"] * 0.65))
    if api_matches:
        score = max(score, 95)
    verified_phishing = "OpenPhish" in verification_sources or google_phishing
    verified_malicious = "URLhaus" in verification_sources or google_malicious or vt_malicious
    verified = verified_phishing or verified_malicious
    verdict = "VERIFIED PHISHING" if verified_phishing else (
        "VERIFIED MALICIOUS" if verified_malicious else ("SUSPICIOUS" if score >= 35 else "NO KNOWN THREAT")
    )
    return {
        "url": url, "final_url": final_url, "redirect_chain": redirects, "host": host,
        "verdict": verdict, "threat_score": min(100, score), "verified": verified,
        "verification_sources": verification_sources,
        "evidence": evidence,
        "layers": layers,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "notice": "No known threat is not proof of safety. DNS, registration, and third-party reputation data may be incomplete.",
    }
