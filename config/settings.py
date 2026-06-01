import os
from dotenv import load_dotenv

load_dotenv()

ANTHROPIC_API_KEY        = os.getenv("ANTHROPIC_API_KEY", "")
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
REQUEST_TIMEOUT          = int(os.getenv("REQUEST_TIMEOUT", "15"))
MAX_PAGES_TO_CRAWL       = int(os.getenv("MAX_PAGES_TO_CRAWL", "3"))
VERIFY_SSL               = os.getenv("VERIFY_SSL", "false").lower() == "true"
USER_AGENT               = os.getenv(
    "USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36",
)

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "ymail.com", "rediffmail.com", "protonmail.com",
}

HIGH_ABUSE_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top",
    ".club", ".online", ".site", ".live", ".icu", ".fun",
    ".buzz", ".cyou", ".monster",
}