from dataclasses import dataclass, field
from typing import Optional

SEVERITY_SCORE: dict[str, int] = {
    "Low": 1, "Medium": 2, "High": 3, "Critical": 5,
}

@dataclass
class RiskFinding:
    detected_element: str
    matched_evidence: str
    rule_triggered:   str
    risk_category:    str
    severity:         str
    rationale:        str
    confidence:       float = 1.0   # 0.0 to 1.0

    @property
    def score(self) -> int:
        return SEVERITY_SCORE.get(self.severity, 1)

@dataclass
class PageElements:
    url:            str
    final_url:      str
    status_code:    int
    title:          str
    text:           str
    all_links:      list[str]      = field(default_factory=list)
    external_links: list[str]      = field(default_factory=list)
    emails:         list[str]      = field(default_factory=list)
    phones:         list[str]      = field(default_factory=list)
    scripts:        list[str]      = field(default_factory=list)
    iframes:        list[str]      = field(default_factory=list)
    meta_tags:      dict[str, str] = field(default_factory=dict)
    form_actions:   list[str]      = field(default_factory=list)
    images:         list[tuple]    = field(default_factory=list)
    server_header:  str            = ""
    content_type:   str            = ""
    error:          Optional[str]  = None

@dataclass
class MerchantRiskReport:
    url:             str
    domain:          str
    scan_timestamp:  str
    page_title:      str
    findings:        list[RiskFinding] = field(default_factory=list)
    overall_rating:  str = "UNKNOWN"
    overall_score:   int = 0
    summary:         str = ""

    def to_dict(self) -> dict:
        return {
            "merchant_url":    self.url,
            "domain":          self.domain,
            "scan_timestamp":  self.scan_timestamp,
            "page_title":      self.page_title,
            "overall_rating":  self.overall_rating,
            "composite_score": self.overall_score,
            "summary":         self.summary,
            "findings": [
                {
                    "detected_element": f.detected_element,
                    "matched_evidence":  f.matched_evidence,
                    "rule_triggered":    f.rule_triggered,
                    "risk_category":     f.risk_category,
                    "severity":          f.severity,
                    "rationale":         f.rationale,
                }
                for f in self.findings
            ],
        }
    