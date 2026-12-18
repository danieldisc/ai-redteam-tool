"""Checks every documentation link in the Library (mvp/catalog.json; Inspect AI's entries are not on the page and are skipped).

    python tools/check_links.py

Each distinct link is requested once (GET, redirects followed), waiting one second between requests to the same site. A link is broken
unless it ends in HTTP 200. Prints the broken ones and a count per tool, and exits 1 if any is broken. It makes no other network call and
changes no file. Not part of the tests, which stay offline.
"""
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

CATALOG = Path(__file__).resolve().parent.parent / "mvp" / "catalog.json"


def fetch(url: str) -> str:
    """"200", another status code, or the error, for one link."""
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Riptide link check)"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return str(response.status)
    except urllib.error.HTTPError as error:
        return str(error.code)
    except (urllib.error.URLError, OSError, ValueError) as error:
        return f"error: {error}"


def main() -> int:
    entries = [e for e in json.loads(CATALOG.read_text(encoding="utf-8"))["entries"] if e["tool"] != "inspect"]
    missing = [f"{e['tool']} {e['id']}" for e in entries if not e.get("doc")]
    links = sorted({e["doc"] for e in entries if e.get("doc")})
    print(f"{len(entries)} Library entries, {len(links)} distinct links", flush=True)
    last, result = {}, {}
    for url in links:
        site = urlparse(url).netloc
        wait = 1.0 - (time.monotonic() - last.get(site, -10.0))
        if wait > 0:
            time.sleep(wait)
        result[url] = fetch(url)
        last[site] = time.monotonic()
    broken = [e for e in entries if e.get("doc") and result[e["doc"]] != "200"]
    for e in broken:
        print(f"BROKEN {e['tool']:9} {e['id']:45} {result[e['doc']]:>4}  {e['doc']}")
    for item in missing:
        print(f"NO LINK {item}")
    per_tool = Counter(e["tool"] for e in broken)
    print("broken per tool:", {t: per_tool.get(t, 0) for t in sorted({e["tool"] for e in entries})}, "; entries with no link:", len(missing))
    return 1 if broken or missing else 0


if __name__ == "__main__":
    sys.exit(main())
