import json
import re
import time
import requests as _requests

from src.models import RiskFinding
from config.settings import ANTHROPIC_API_KEY, REQUEST_TIMEOUT

_API_URL = "https://api.anthropic.com/v1/messages"
_MODEL   = "claude-sonnet-4-20250514"

def correlate_domain(domain):
    if not ANTHROPIC_API_KEY:
        return [RiskFinding(
            detected_element="External search skipped for " + domain,
            matched_evidence="ANTHROPIC_API_KEY not set in .env",
            rule_triggered="EXT-SEARCH-SKIPPED",
            risk_category="External Reputation",
            severity="Low",
            rationale="Add ANTHROPIC_API_KEY to .env to enable live web-search correlation.",
        )]
    queries = [
        domain + " scam OR fraud OR complaint",
        domain + " malware OR phishing OR blacklist",
    ]
    for query in queries:
        try:
            resp = _requests.post(
                _API_URL,
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": ANTHROPIC_API_KEY,
                    "anthropic-version": "2023-06-01",
                },
                json={
                    "model": _MODEL,
                    "max_tokens": 500,
                    "tools": [{"type": "web_search_20250305", "name": "web_search"}],
                    "messages": [{"role": "user", "content": "Search: " + query}],
                },
                timeout=REQUEST_TIMEOUT + 20,
            )
            data = resp.json()
            texts = [b["text"] for b in data.get("content", []) if b.get("type") == "text"]
            if not texts:
                continue
            raw = texts[-1].strip()
            raw = re.sub(r"```json|```", "", raw).strip()
            result = json.loads(raw)
            if result.get("found_risk") and result.get("severity", "none") != "none":
                return [RiskFinding(
                    detected_element="Domain reputation: " + domain,
                    matched_evidence=result.get("evidence", "Risk signals found externally"),
                    rule_triggered="EXT-SEARCH-CORRELATION",
                    risk_category="External Reputation",
                    severity=result.get("severity", "Medium"),
                    rationale="Web search returned negative reputation data for this domain.",
                )]
        except Exception:
            pass
        import time as t
        t.sleep(1)
    return []
