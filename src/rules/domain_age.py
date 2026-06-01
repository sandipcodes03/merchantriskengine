import whois
from datetime import datetime, timezone
from src.models import RiskFinding


def check_domain_age(domain: str) -> list[RiskFinding]:
    """Flag domains registered less than 6 months ago."""
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return [RiskFinding(
                detected_element=f"WHOIS creation date missing for {domain}",
                matched_evidence="WHOIS returned no creation date",
                rule_triggered="WHOIS-NO-DATE",
                risk_category="Domain Reputation",
                severity="Medium",
                rationale="Inability to verify domain age is a risk signal.",
            )]

        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)

        age_days = (datetime.now(timezone.utc) - created).days

        if age_days < 90:
            severity = "High"
            label = "less than 90 days old"
        elif age_days < 180:
            severity = "Medium"
            label = "less than 6 months old"
        else:
            return []  # domain is old enough, no risk

        return [RiskFinding(
            detected_element=f"Domain age: {age_days} days ({label})",
            matched_evidence=f"WHOIS creation date: {created.strftime('%Y-%m-%d')}",
            rule_triggered="WHOIS-NEW-DOMAIN",
            risk_category="Domain Reputation",
            severity=severity,
            rationale=(
                f"Domain registered only {age_days} days ago. "
                "Fraudulent merchant sites are typically newly registered. "
                "PCI DSS merchant onboarding guidelines recommend verifying domain age."
            ),
        )]
    except Exception as e:
        return [RiskFinding(
            detected_element=f"WHOIS lookup failed for {domain}",
            matched_evidence=str(e),
            rule_triggered="WHOIS-LOOKUP-FAILED",
            risk_category="Domain Reputation",
            severity="Low",
            rationale="Could not retrieve WHOIS data for domain age verification.",
        )]