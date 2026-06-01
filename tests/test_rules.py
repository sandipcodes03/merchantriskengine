import pytest
from src.models import PageElements
from src.rules.detector import run_all_rules

def _page(**kwargs):
    defaults = dict(url="https://example.com", final_url="https://example.com",
                    status_code=200, title="Test", text="")
    defaults.update(kwargs)
    return PageElements(**defaults)

def test_r01_suspicious_tld_fires():
    page = _page(url="https://shop.online/", final_url="https://shop.online/")
    assert any(f.rule_triggered == "R01-SUSPICIOUS_TLD" for f in run_all_rules(page))

def test_r01_clean_tld_no_fire():
    page = _page(url="https://shop.com/", final_url="https://shop.com/")
    assert not any(f.rule_triggered == "R01-SUSPICIOUS_TLD" for f in run_all_rules(page))

def test_r03_http_fires():
    page = _page(url="http://shop.com/", final_url="http://shop.com/")
    assert any(f.rule_triggered == "R03-NO_HTTPS" for f in run_all_rules(page))

def test_r05_piracy_fires():
    page = _page(text="Download the keygen and crack your software for free!")
    assert any(f.rule_triggered == "R05-PIRACY_CONTENT" for f in run_all_rules(page))

def test_r07_crypto_fires():
    page = _page(text="Connect wallet and claim your airdrop reward now!")
    assert any(f.rule_triggered == "R07-CRYPTO_SCAM_SIGNAL" for f in run_all_rules(page))

def test_r09_missing_legal_fires():
    page = _page(text="Welcome to our awesome store. Buy now!")
    assert any(f.rule_triggered == "R09-MISSING_LEGAL_PAGES" for f in run_all_rules(page))

def test_r10_no_contact_fires():
    page = _page(text="Buy our products! Great deals available.")
    assert any(f.rule_triggered == "R10-NO_CONTACT_INFO" for f in run_all_rules(page))

def test_r14_fetch_failure_fires():
    page = _page(status_code=0, error="Connection refused")
    assert any(f.rule_triggered == "R14-FETCH_FAILURE" for f in run_all_rules(page))