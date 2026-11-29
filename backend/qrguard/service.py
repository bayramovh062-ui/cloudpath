from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from .analyze import analyze_url, as_ip, defang, parse, registrable


def check_url(url: str, live: bool = False) -> dict:
    """Offline by default. live=True also follows redirects and looks up domain age."""
    parse(url)  # raises ValueError for bad input
    if not live:
        return analyze_url(url)

    from .net import domain_age_days, follow_redirects

    chain, blocked, _ = follow_redirects(url)
    final_host = urlparse(chain[-1]).hostname or ""
    age = None
    if not blocked and final_host and as_ip(final_host) is None:
        age = domain_age_days(registrable(final_host))
    return analyze_url(url, chain=chain, domain_age_days=age, blocked=blocked)


def evaluate(path: Path) -> dict:
    """Measure the offline analyser on the text-only test set (nothing is fetched)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    false_positives, missed = [], []
    for item in data["benign"]:
        if analyze_url(item["url"], domain_age_days=item.get("domain_age_days"))["verdict"] != "safe":
            false_positives.append(defang(item["url"]))
    for item in data["suspicious"]:
        if analyze_url(item["url"], domain_age_days=item.get("domain_age_days"))["verdict"] == "safe":
            missed.append(defang(item["url"]))
    return {
        "benign_total": len(data["benign"]),
        "benign_ok": len(data["benign"]) - len(false_positives),
        "suspicious_total": len(data["suspicious"]),
        "suspicious_detected": len(data["suspicious"]) - len(missed),
        "false_positives": false_positives,
        "missed": missed,
        "note": data.get("_meta", {}).get("note", ""),
    }
