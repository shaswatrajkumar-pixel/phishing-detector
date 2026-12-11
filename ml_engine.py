"""Reproducible URL feature extraction and a lightweight local ensemble."""

from __future__ import annotations

import ipaddress
import math
import re
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier, VotingClassifier

RISKY_TLDS = {"xyz", "top", "tk", "gq", "ml", "cf", "work", "click", "zip", "icu"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly"}
FEATURE_NAMES = (
    "url_length", "host_length", "path_length", "query_length", "subdomain_count",
    "dot_count", "hyphen_count", "digit_ratio", "special_ratio", "entropy",
    "has_at", "uses_ip", "https", "risky_tld", "has_punycode", "has_hex_escape",
    "has_brand_keyword", "has_login_keyword", "shortener", "port_nonstandard",
)


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {char: text.count(char) for char in set(text)}
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def extract_features(url: str) -> dict[str, float]:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        decoded = unquote(url).lower()
        labels = host.split(".") if host else []
        tld = labels[-1] if labels else ""
        try:
            ipaddress.ip_address(host)
            uses_ip = 1
        except ValueError:
            uses_ip = 0
        port = parts.port
    except ValueError:
        parts, host, labels, tld, decoded, uses_ip, port = urlsplit(""), "", [], "", url.lower(), 0, None
    length = max(len(url), 1)
    alphanumeric = sum(char.isalnum() for char in url)
    return {
        "url_length": min(len(url), 2048) / 2048,
        "host_length": min(len(host), 255) / 255,
        "path_length": min(len(parts.path), 1024) / 1024,
        "query_length": min(len(parts.query), 1024) / 1024,
        "subdomain_count": min(max(len(labels) - 2, 0), 10) / 10,
        "dot_count": min(url.count("."), 20) / 20,
        "hyphen_count": min(url.count("-"), 20) / 20,
        "digit_ratio": sum(char.isdigit() for char in url) / length,
        "special_ratio": (length - alphanumeric) / length,
        "entropy": min(_entropy(url), 8) / 8,
        "has_at": float("@" in url),
        "uses_ip": float(uses_ip),
        "https": float(parts.scheme.lower() == "https"),
        "risky_tld": float(tld in RISKY_TLDS),
        "has_punycode": float("xn--" in host),
        "has_hex_escape": float(bool(re.search(r"%[0-9a-f]{2}", url, re.I))),
        "has_brand_keyword": float(bool(re.search(r"google|microsoft|apple|paypal|amazon|netflix|sbi|hdfc|icici|paytm|phonepe|upi|irctc|flipkart|instagram|facebook", host, re.I))),
        "has_login_keyword": float(bool(re.search(r"login|verify|secure|account|signin|update|wallet|banking", decoded))),
        "shortener": float(host in SHORTENERS),
        "port_nonstandard": float(port is not None and port not in (80, 443)),
    }


def _training_data() -> tuple[np.ndarray, np.ndarray]:
    """Create deterministic synthetic examples to initialize a local feature model."""
    examples: list[list[float]] = []
    labels: list[int] = []
    safe_hosts = ("www.example.com", "docs.python.org", "www.wikipedia.org", "shop.example.org", "status.service.net")
    bad_hosts = (
        "secure-login-example.xyz", "paypal-account-verify.top", "microsoft-support.click",
        "192.0.2.10", "xn--signin-4ve.example", "account-update-bank.work",
    )
    paths = ("", "/", "/about", "/products/item", "/docs/reference")
    bad_paths = ("/login/verify", "/account/secure/update", "/signin?session=928374", "/wallet/confirm")
    for i in range(1200):
        malicious = int(i % 2 == 0)
        if malicious:
            host = bad_hosts[(i // 2) % len(bad_hosts)]
            path = bad_paths[(i // 12) % len(bad_paths)]
            scheme = "http" if i % 4 else "https"
            noise = f"?id={i}a9f3&continue=%2Faccount" if i % 3 else ""
        else:
            host = safe_hosts[(i // 2) % len(safe_hosts)]
            path = paths[(i // 10) % len(paths)]
            scheme = "https"
            noise = f"?page={i % 20}" if i % 5 == 0 else ""
        url = f"{scheme}://{host}{path}{noise}"
        features = extract_features(url)
        examples.append([features[name] for name in FEATURE_NAMES])
        labels.append(malicious)
    return np.asarray(examples), np.asarray(labels)


@lru_cache(maxsize=1)
def _model() -> VotingClassifier:
    x_train, y_train = _training_data()
    model = VotingClassifier(
        estimators=[
            ("rf", RandomForestClassifier(n_estimators=120, max_depth=9, min_samples_leaf=2, random_state=47, class_weight="balanced")),
            ("gb", GradientBoostingClassifier(n_estimators=80, max_depth=2, learning_rate=0.07, random_state=47)),
        ],
        voting="soft",
        weights=[0.6, 0.4],
    )
    model.fit(x_train, y_train)
    return model


def predict(url: str) -> dict[str, object]:
    features = extract_features(url)
    vector = np.asarray([[features[name] for name in FEATURE_NAMES]])
    probability = float(_model().predict_proba(vector)[0][1])
    return {
        "probability": round(probability, 4),
        "percent": round(probability * 100, 1),
        "model": "RandomForest + GradientBoosting (local synthetic bootstrap training)",
        "features": features,
        "feature_names": list(FEATURE_NAMES),
    }
