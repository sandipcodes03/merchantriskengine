import urllib.parse
from datetime import datetime, timezone

from src.models import MerchantRiskReport
from src.crawler.fetcher import fetch_page
from src.rules.detector import run_all_rules
from src.external.correlator import correlate_domain
from src.scoring.rater import compute_rating


def assess_merchant(url: str) -> MerchantRiskReport:
    domain = urllib.parse.urlparse(url).netloc or url

    report = MerchantRiskReport(
        url=url,
        domain=domain,
        scan_timestamp=datetime.now(timezone.utc).isoformat(),
        page_title="(pending)",
    )

    page = fetch_page(url)
    report.page_title = page.title or "(no title)"

    report.findings.extend(run_all_rules(page))
    report.findings.extend(correlate_domain(domain))

    compute_rating(report)

    return report