import json
import os
import sys
import time

import requests

from common import RAW, UA, log_download

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
KEY = os.environ.get("NVD_API_KEY")
DELAY = 0.8 if KEY else 6.5  # NVD rate limits: ~50 req/30s with key, 5 without


def slim(item: dict) -> dict:
    """Keep only the fields we model on, so the file stays small."""
    c = item["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    cvss = None
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0")):
        entries = c.get("metrics", {}).get(key)
        if entries:
            m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            d = m["cvssData"]
            cvss = {
                "vector": d.get("vectorString"),
                "score": d.get("baseScore"),
                "version": ver,
                "source": m.get("source"),
                "type": m.get("type"),
            }
            break
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])})
    prods = set()
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                p = m["criteria"].split(":")
                if len(p) > 4:
                    prods.add(f"{p[3]}:{p[4]}")
    return {
        "id": c["id"],
        "published": c["published"],
        "status": c.get("vulnStatus"),
        "description": desc,
        "cvss": cvss,
        "cwes": cwes,
        "products": sorted(prods)[:10],
        "last_modified": c.get("lastModified"),
    }


def fetch(session: requests.Session, start: int) -> dict:
    for attempt in range(8):
        try:
            r = session.get(URL, params={"startIndex": start, "resultsPerPage": PAGE}, timeout=90)
            if r.status_code == 200:
                return r.json()
            print(f"HTTP {r.status_code} at {start}, retrying")
        except (requests.RequestException, ValueError) as e:
            print(f"error at {start}: {e}, retrying")
        time.sleep(min(30, 5 * (attempt + 1)))
    sys.exit("Giving up. Rerun the script and it will resume.")


def main() -> None:
    out_dir = RAW / "nvd"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "cves.jsonl"
    start = 0
    if out.exists():
        with open(out, "rb") as f:
            start = sum(1 for _ in f)
        print(f"Resuming from {start}")
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    if KEY:
        s.headers["apiKey"] = KEY
    else:
        print("No NVD_API_KEY set: this will be slow (about 30 min).")
    while True:
        data = fetch(s, start)
        items = data.get("vulnerabilities", [])
        total = data["totalResults"]
        if not items:
            break
        with open(out, "a", encoding="utf-8") as f:
            for it in items:
                f.write(json.dumps(slim(it)) + "\n")
        start += len(items)
        print(f"{start}/{total}")
        if start >= total:
            break
        time.sleep(DELAY)
    log_download("NVD API 2.0", URL, out)


if __name__ == "__main__":
    main()