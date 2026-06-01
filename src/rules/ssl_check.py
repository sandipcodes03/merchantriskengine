import ssl
import socket
from datetime import datetime, timezone
from src.models import RiskFinding


def check_ssl(domain: str) -> list[RiskFinding]:
    findings = []
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            socket.socket(), server_hostname=domain
        ) as s:
            s.settimeout(10)
            s.connect((domain, 443))
            cert = s.getpeercert()

        # Check expiry
        expires = datetime.strptime(
            cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days

        if days_left < 0:
            findings.append(RiskFinding(
                detected_element="SSL certificate expired",
                matched_evidence=f"Certificate expired on {expires.date()}",
                rule_triggered="SSL-EXPIRED",
                risk_category="Technical Security",
                severity="Critical",
                rationale="An expired SSL cert on a merchant site means customer data is at risk.",
            ))
        elif days_left < 15:
            findings.append(RiskFinding(
                detected_element=f"SSL expiring in {days_left} days",
                matched_evidence=f"Certificate expires {expires.date()}",
                rule_triggered="SSL-EXPIRING-SOON",
                risk_category="Technical Security",
                severity="Medium",
                rationale="SSL cert expiring soon — legitimate businesses renew in advance.",
            ))

        # Check issuer
        issuer = dict(x[0] for x in cert.get("issuer", []))
        org = issuer.get("organizationName", "")
        if not org:
            findings.append(RiskFinding(
                detected_element="SSL issuer organisation missing",
                matched_evidence=f"Issuer data: {issuer}",
                rule_triggered="SSL-NO-ORG",
                risk_category="Technical Security",
                severity="Low",
                rationale="Missing organisation in SSL issuer is common with free/automated certs.",
            ))

    except ssl.SSLError as e:
        findings.append(RiskFinding(
            detected_element="SSL error on connection",
            matched_evidence=str(e),
            rule_triggered="SSL-ERROR",
            risk_category="Technical Security",
            severity="High",
            rationale="SSL handshake failure means the site cannot be trusted for secure transactions.",
        ))
    except Exception:
        pass  # site may be HTTP only — r03 already catches that

    return findings