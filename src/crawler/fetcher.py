import re
import urllib.parse
import warnings
from typing import Optional

import requests
from bs4 import BeautifulSoup

from src.models import PageElements
from config.settings import REQUEST_TIMEOUT, VERIFY_SSL, USER_AGENT

warnings.filterwarnings("ignore", message="Unverified HTTPS request")
HEADERS = {"User-Agent": USER_AGENT}

def fetch_page(url: str) -> PageElements:
    meta = {"url": url, "final_url": url, "status": 0, "server": "", "content_type": ""}
    try:
        resp = requests.get(url, headers=HEADERS, timeout=REQUEST_TIMEOUT,
                            allow_redirects=True, verify=VERIFY_SSL)
        meta["status"]       = resp.status_code
        meta["final_url"]    = resp.url
        meta["server"]       = resp.headers.get("Server", "")
        meta["content_type"] = resp.headers.get("Content-Type", "")

        if resp.status_code >= 400:
            return PageElements(url=url, final_url=resp.url,
                                status_code=resp.status_code, title="", text="",
                                error=f"HTTP {resp.status_code}")

        soup = BeautifulSoup(resp.text, "lxml")
        base_netloc = urllib.parse.urlparse(resp.url).netloc

        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        text  = soup.get_text(" ", strip=True)[:10_000]
        title = (soup.title.string or "").strip() if soup.title else ""

        all_links      = [a.get("href", "") for a in soup.find_all("a", href=True)]
        external_links = [l for l in all_links
                          if l.startswith("http") and base_netloc not in l]
        emails  = list(set(re.findall(
            r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", text)))
        phones  = list(set(re.findall(r"(?:\+?\d[\d\s\-().]{7,}\d)", text)))
        scripts = [s.get("src", "") for s in soup.find_all("script", src=True)]
        iframes = [f.get("src", "") for f in soup.find_all("iframe", src=True)]
        meta_tags = {m.get("name","").lower(): m.get("content","")
                     for m in soup.find_all("meta") if m.get("name")}
        form_actions = [f.get("action","") for f in soup.find_all("form")]
        images = [(i.get("src",""), i.get("alt","")) for i in soup.find_all("img")]

        return PageElements(
            url=url, final_url=resp.url, status_code=resp.status_code,
            title=title, text=text, all_links=all_links,
            external_links=external_links, emails=emails, phones=phones,
            scripts=scripts, iframes=iframes, meta_tags=meta_tags,
            form_actions=form_actions, images=images,
            server_header=meta["server"], content_type=meta["content_type"],
        )
    except Exception as e:
        return PageElements(url=url, final_url=url, status_code=0,
                            title="", text="", error=str(e))
    
def crawl_site(start_url: str, max_pages: int = 3) -> list[PageElements]:
    """
    Crawl up to max_pages pages starting from start_url.
    Returns a list of PageElements, one per page visited.
    """
    from urllib.parse import urljoin, urlparse
    visited = set()
    to_visit = [start_url]
    results = []
    base_domain = urlparse(start_url).netloc

    while to_visit and len(results) < max_pages:
        url = to_visit.pop(0)
        if url in visited:
            continue
        visited.add(url)

        page = fetch_page(url)
        results.append(page)

        # Only follow links on same domain
        for link in page.all_links:
            full = urljoin(url, link)
            if (urlparse(full).netloc == base_domain
                    and full not in visited
                    and len(to_visit) < 10):
                to_visit.append(full)

    return results