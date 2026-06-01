# Merchant Risk Assessment Engine

A Python tool that automatically scans merchant websites and detects fraud, compliance issues, and security risks before onboarding.

---

## What It Does
Input: Merchant website URL
↓
Crawls the website (fetches HTML, text, links, emails)
↓
Runs 8 risk detection rules
↓
Cross-checks against external sources (Anthropic Web Search)
↓
Output: Risk rating + structured JSON report
---

## Risk Rules

| Rule | What It Detects | Severity |
|------|----------------|----------|
| R01 | Suspicious TLD (.online, .xyz, .tk) | High |
| R03 | No HTTPS / unencrypted HTTP | High |
| R05 | Piracy content (keygen, crack, warez) | High |
| R07 | Crypto scam signals (airdrop, connect wallet) | Critical |
| R09 | Missing legal pages (Privacy, ToS, Refund) | High |
| R10 | No contact information | High |
| R11 | Free email as business contact | Medium |
| R14 | Site unreachable or HTTP error | High |

---

## Risk Rating

| Score | Rating |
|-------|--------|
| 18+ or any Critical | CRITICAL RISK |
| 10+ or 2+ High | HIGH RISK |
| 5+ or any Medium | MEDIUM RISK |
| Below 5 | LOW RISK |

---

## Project Structure
merchant_risk_engine/
├── main.py                    ← CLI entry point
├── requirements.txt
├── .env.example               ← copy to .env and add keys
├── config/
│   └── settings.py            ← all configuration
├── src/
│   ├── engine.py              ← master pipeline
│   ├── models.py              ← data classes
│   ├── crawler/
│   │   └── fetcher.py         ← website crawler
│   ├── rules/
│   │   └── detector.py        ← 8 risk rules
│   ├── external/
│   │   └── correlator.py      ← Anthropic web search
│   ├── scoring/
│   │   └── rater.py           ← risk scoring
│   └── output/
│       └── reporter.py        ← terminal + JSON output
└── tests/
└── test_rules.py          ← 8 unit tests
---

## Setup

```bash
# 1. Clone the repo
git clone https://github.com/sandipcodes03/merchantriskengine.git
cd merchantriskengine

# 2. Create virtual environment
python -m venv .venv
.venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Add your API key
copy .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

---

## Usage

```bash
# Scan a single site
python main.py https://example.com

# Scan multiple sites
python main.py https://site1.com https://site2.com

# Skip external web search
python main.py https://example.com --no-external

# Run tests
python -m pytest tests/ -v
```

---

## Sample Output

```json
{
  "merchant_url": "https://zylotechindia.online/",
  "domain": "zylotechindia.online",
  "overall_rating": "HIGH RISK",
  "composite_score": 15,
  "findings": [
    {
      "detected_element": "Domain TLD: .online",
      "rule_triggered": "R01-SUSPICIOUS_TLD",
      "risk_category": "Domain Reputation",
      "severity": "High",
      "rationale": "TLDs like .online are heavily associated with spam and fraud."
    }
  ]
}
```

---

## Tech Stack

- Python 3.12
- requests + BeautifulSoup4 — web crawling
- rich — terminal output formatting
- Anthropic API — external web search correlation
- pytest — unit testing