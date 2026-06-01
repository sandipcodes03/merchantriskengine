import requests
from src.models import RiskFinding
from config.settings import GOOGLE_SAFE_BROWSING_KEY


def check_safe_browsing(url: str) -> list[RiskFinding]:
    if not GOOGLE_SAFE_BROWSING_KEY:
        return []
    try:
        resp = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find"
            f"?key={GOOGLE_SAFE_BROWSING_KEY}",
            json={
                "client": {"clientId": "merchant-risk", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE", "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            },
            timeout=10,
        )
        data = resp.json()
        if data.get("matches"):
            threat = data["matches"][0]
            return [RiskFinding(
                detected_element=f"Google Safe Browsing hit: {url}",
                matched_evidence=f"Threat type: {threat.get('threatType')}",
                rule_triggered="EXT-GOOGLE-SAFE-BROWSING",
                risk_category="External Reputation",
                severity="Critical",
                rationale=(
                    "URL is listed in Google Safe Browsing — "
                    "actively flagged as malware, phishing, or unwanted software. "
                    "Used by Chrome, Firefox, Safari to block users."
                ),
            )]
    except Exception:
        pass
    return []