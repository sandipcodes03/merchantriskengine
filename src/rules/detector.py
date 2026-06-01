import re
import urllib.parse
from typing import Callable

from src.models import PageElements, RiskFinding
from config.settings import FREE_EMAIL_DOMAINS, HIGH_ABUSE_TLDS

RuleFn = Callable[[PageElements, str], list[RiskFinding]]
RULE_REGISTRY: list[RuleFn] = []

def rule(fn: RuleFn) -> RuleFn:
    RULE_REGISTRY.append(fn)
    return fn

@rule
def r01_suspicious_tld(page: PageElements, domain: str) -> list[RiskFinding]:
    tld = "." + domain.split(".")[-1]
    if tld in HIGH_ABUSE_TLDS:
        return [RiskFinding(
            detected_element=f"Domain TLD: {tld}",
            matched_evidence=f"Domain '{domain}' uses high-abuse TLD '{tld}'",
            rule_triggered="R01-SUSPICIOUS_TLD",
            risk_category="Domain Reputation",
            severity="High",
            rationale=f"TLDs like {tld} are heavily associated with spam, phishing, and fraud.",
        )]
    return []

@rule
def r03_no_https(page: PageElements, domain: str) -> list[RiskFinding]:
    if page.final_url.startswith("http://"):
        return [RiskFinding(
            detected_element="Protocol: HTTP (no TLS)",
            matched_evidence="Final URL is unencrypted HTTP",
            rule_triggered="R03-NO_HTTPS",
            risk_category="Technical Security",
            severity="High",
            rationale="PCI-DSS 4.0 requires TLS for all pages handling personal or payment data.",
        )]
    return []

@rule
def r05_piracy_indicators(page: PageElements, domain: str) -> list[RiskFinding]:
    piracy_re = re.compile(
        r"\b(crack(ed)?|keygen|serial[\s_-]?key|nulled|warez|activat(or|ed)\s+free)\b",
        re.IGNORECASE,
    )
    hits = list(set(m.group() for m in piracy_re.finditer(page.text)))
    if not hits:
        return []
    return [RiskFinding(
        detected_element=f"Piracy terms: {', '.join(hits[:5])}",
        matched_evidence=f"{len(hits)} piracy-related term(s) found",
        rule_triggered="R05-PIRACY_CONTENT",
        risk_category="Intellectual Property Violation",
        severity="High",
        rationale="Distribution of cracked software violates copyright law and payment processor AUP.",
    )]

@rule
def r07_crypto_scam(page: PageElements, domain: str) -> list[RiskFinding]:
    crypto_re = re.compile(
        r"\b(airdrop|nft\s+mint|connect\s+wallet|web3\s+profit|seed\s+phrase)\b",
        re.IGNORECASE,
    )
    hits = list(set(m.group() for m in crypto_re.finditer(page.text)))
    if not hits:
        return []
    return [RiskFinding(
        detected_element=f"Crypto/Web3 signals: {', '.join(hits)}",
        matched_evidence="Page references wallet connection or airdrop language",
        rule_triggered="R07-CRYPTO_SCAM_SIGNAL",
        risk_category="Financial Fraud",
        severity="Critical",
        rationale="Wallet-connect and airdrop language is the primary vector for crypto drainer scams.",
    )]

@rule
def r09_missing_legal_pages(page: PageElements, domain: str) -> list[RiskFinding]:
    required = {
        "privacy": "Privacy Policy",
        "terms": "Terms of Service",
        "refund": "Refund Policy",
        "contact": "Contact Page",
        "disclaimer": "Disclaimer",
    }
    combined = page.text.lower() + " ".join(page.all_links).lower()
    missing = [label for kw, label in required.items() if kw not in combined]
    if len(missing) >= 4:
        sev = "High"
    elif len(missing) >= 2:
        sev = "Medium"
    else:
        return []
    return [RiskFinding(
        detected_element=f"Missing pages: {', '.join(missing)}",
        matched_evidence=f"{len(missing)} of {len(required)} compliance pages not found",
        rule_triggered="R09-MISSING_LEGAL_PAGES",
        risk_category="Compliance & Transparency",
        severity=sev,
        rationale="GDPR Art. 13 and FTC guidelines mandate privacy policies, ToS, and refund terms.",
    )]

@rule
def r10_no_contact_info(page: PageElements, domain: str) -> list[RiskFinding]:
    if not page.emails and not page.phones:
        return [RiskFinding(
            detected_element="No email or phone found",
            matched_evidence="Zero contact details detected on page",
            rule_triggered="R10-NO_CONTACT_INFO",
            risk_category="Identity & Transparency",
            severity="High",
            rationale="Complete absence of contact info is a strong fraud signal.",
        )]
    return []

@rule
def r11_free_email(page: PageElements, domain: str) -> list[RiskFinding]:
    free = [e for e in page.emails if any(fd in e.lower() for fd in FREE_EMAIL_DOMAINS)]
    if not free:
        return []
    return [RiskFinding(
        detected_element=f"Free-provider emails: {', '.join(free)}",
        matched_evidence=f"{len(free)} personal email(s) used as business contact",
        rule_triggered="R11-FREE_EMAIL_CONTACT",
        risk_category="Identity & Transparency",
        severity="Medium",
        rationale="Legitimate businesses use domain-matched emails. Free providers reduce accountability.",
    )]

@rule
def r14_fetch_failure(page: PageElements, domain: str) -> list[RiskFinding]:
    if page.error and page.status_code == 0:
        return [RiskFinding(
            detected_element="Fetch failure",
            matched_evidence=page.error,
            rule_triggered="R14-FETCH_FAILURE",
            risk_category="Technical Risk",
            severity="High",
            rationale="Unable to retrieve site. May indicate a takedown or phishing page.",
        )]
    if page.status_code >= 400:
        return [RiskFinding(
            detected_element=f"HTTP {page.status_code} response",
            matched_evidence=f"Server returned {page.status_code}",
            rule_triggered="R14-HTTP-ERROR",
            risk_category="Technical Risk",
            severity="Medium",
            rationale="A 4xx from a claimed live merchant may be a deactivated scam page.",
        )]
    return []

def run_all_rules(page: PageElements) -> list[RiskFinding]:
    domain = urllib.parse.urlparse(page.final_url or page.url).netloc
    findings: list[RiskFinding] = []
    for rule_fn in RULE_REGISTRY:
        findings.extend(rule_fn(page, domain))
    return findings