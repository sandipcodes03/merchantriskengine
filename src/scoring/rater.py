from src.models import MerchantRiskReport


def compute_rating(report: MerchantRiskReport) -> MerchantRiskReport:
    findings = report.findings
    if not findings:
        report.overall_rating = "LOW RISK"
        report.overall_score  = 0
        report.summary = "No significant risk indicators detected."
        return report

    score      = sum(f.score for f in findings)
    severities = [f.severity for f in findings]
    categories = list({f.risk_category for f in findings})

    n_critical = severities.count("Critical")
    n_high     = severities.count("High")
    n_medium   = severities.count("Medium")
    n_low      = severities.count("Low")

    if score >= 18 or n_critical >= 1:
        rating = "CRITICAL RISK"
    elif score >= 10 or n_high >= 2:
        rating = "HIGH RISK"
    elif score >= 5 or n_medium >= 1:
        rating = "MEDIUM RISK"
    else:
        rating = "LOW RISK"

    report.overall_rating = rating
    report.overall_score  = score
    report.summary = (
        f"Detected {len(findings)} finding(s) across "
        f"{len(categories)} category(ies): {', '.join(sorted(categories))}. "
        f"Severity — Critical: {n_critical}, High: {n_high}, "
        f"Medium: {n_medium}, Low: {n_low}. Score: {score}/~25."
    )
    return report