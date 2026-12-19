import datetime as dt

import requests

from common import RAW, UA, log_download

URL = "https://epss.cyentia.com/epss_scores-{d}.csv.gz"
OUT_DIR = RAW / "epss"


def month_starts(start: dt.date, end: dt.date):
    d = start
    while d <= end:
        yield d
        d = dt.date(d.year + (d.month == 12), d.month % 12 + 1, 1)


def have(d: dt.date) -> bool:
    return any(
        (OUT_DIR / f"epss_scores-{(d + dt.timedelta(days=i)).isoformat()}.csv.gz").exists()
        for i in range(4)
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for d in month_starts(dt.date(2023, 12, 1), dt.date(2025, 12, 1)):
        if have(d):
            continue
        for offset in range(4):  # fall back to the next few days if a file is blocked
            day = d + dt.timedelta(days=offset)
            url = URL.format(d=day.isoformat())
            r = requests.get(url, headers={"User-Agent": UA}, timeout=120, allow_redirects=True)
            if r.status_code == 200:
                out = OUT_DIR / f"epss_scores-{day.isoformat()}.csv.gz"
                out.write_bytes(r.content)
                log_download("EPSS (FIRST)", url, out)
                print(f"saved {out.name} ({len(r.content) // 1024} KB)")
                break
            print(f"WARN {day}: HTTP {r.status_code}")
        else:
            print(f"FAILED {d}: no snapshot within 3 days")


if __name__ == "__main__":
    main()