import datetime
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
UA = "vuln-triage-platform/0.1 (portfolio project)"


def log_download(source: str, url: str, path: Path) -> None:
    """Append a provenance record: feeds data/README.md later."""
    RAW.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    rec = {
        "source": source,
        "url": url,
        "file": str(path.relative_to(ROOT)),
        "retrieved_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "bytes": path.stat().st_size,
        "sha256": h.hexdigest(),
    }
    with open(RAW / "_manifest.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")