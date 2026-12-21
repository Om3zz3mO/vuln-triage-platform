import requests

from common import RAW, UA, log_download

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    out = RAW / "kev.json"
    r = requests.get(URL, headers={"User-Agent": UA}, timeout=60)
    r.raise_for_status()
    out.write_bytes(r.content)
    data = r.json()
    print(f"KEV: {len(data['vulnerabilities'])} entries, catalog version {data.get('catalogVersion')}")
    log_download("CISA KEV", URL, out)


if __name__ == "__main__":
    main()