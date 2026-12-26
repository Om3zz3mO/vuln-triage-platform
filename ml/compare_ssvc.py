"""Compare the served model's test-set decisions with CISA's SSVC assessments (Vulnrichment, CC0)."""
import json
import re
import zipfile

import pandas as pd
import requests

import text_utils  # noqa: F401
from common import RAW, ROOT, UA, log_download
from features import cutoff_for_budget

URL = "https://codeload.github.com/cisagov/vulnrichment/zip/refs/heads/develop"
ZIP = RAW / "vulnrichment.zip"
PROC = ROOT / "data" / "processed"
BUDGET = 0.05


def download() -> None:
    if ZIP.exists():
        return
    RAW.mkdir(parents=True, exist_ok=True)
    part = ZIP.with_suffix(".part")
    print("Downloading Vulnrichment (about 450 MB)...")
    with requests.get(URL, headers={"User-Agent": UA}, stream=True, timeout=120) as r:
        r.raise_for_status()
        with open(part, "wb") as f:
            f.writelines(r.iter_content(1 << 20))
    part.replace(ZIP)
    log_download("CISA Vulnrichment", URL, ZIP)


def load_ssvc(wanted: set[str]) -> pd.DataFrame:
    rows = []
    with zipfile.ZipFile(ZIP) as z:
        for name in z.namelist():
            m = re.search(r"(CVE-\d{4}-\d+)\.json$", name)
            if not m or m[1] not in wanted:
                continue
            for adp in json.loads(z.read(name)).get("containers", {}).get("adp", []):
                if adp.get("providerMetadata", {}).get("shortName") != "CISA-ADP":
                    continue
                for metric in adp.get("metrics", []):
                    other = metric.get("other", {})
                    if other.get("type") != "ssvc":
                        continue
                    opts = {k: str(v).lower() for o in other["content"].get("options", []) for k, v in o.items()}
                    rows.append((m[1], opts.get("Exploitation"), opts.get("Automatable"), opts.get("Technical Impact")))
    return pd.DataFrame(rows, columns=["cve", "exploitation", "automatable", "impact"]).drop_duplicates("cve")


def main() -> None:
    download()
    ds = pd.read_parquet(PROC / "dataset.parquet", columns=["cve", "split", "label", "cvss_score"])
    test = ds[ds["split"] == "test"]
    t = (test.merge(pd.read_parquet(PROC / "preds_final_lr.parquet"), on="cve")
             .merge(pd.read_parquet(PROC / "test_epss.parquet")[["cve", "epss"]], on="cve"))
    assert len(t) == len(test)

    # cutoffs use the whole test set, so each method gets the same review budget
    epss = t["epss"].fillna(0)
    t["Model"] = t["score"] >= cutoff_for_budget(t["score"].to_numpy(), BUDGET)
    t["EPSS"] = epss >= cutoff_for_budget(epss.to_numpy(), BUDGET)
    t["CVSS >= 9"] = t["cvss_score"] >= 9

    j = t.merge(load_ssvc(set(t["cve"])), on="cve")
    print(f"CISA assessment found for {len(j)} of {len(t)} test CVEs ({len(j) / len(t):.1%})")
    # KEV CVEs are the training target, so leave them out to get an independent comparison
    j = j[j["label"] == 0]

    proof = j["exploitation"].isin(["poc", "active"])
    severe = (j["automatable"] == "yes") & (j["impact"] == "total")
    groups = {
        "All assessed, not in KEV": pd.Series(True, index=j.index),
        "Proof of concept or active exploitation": proof,
        "Automatable with total impact": severe,
        "Both of the above": proof & severe,
        "None of these (none, not automatable, partial)":
            ~proof & (j["automatable"] == "no") & (j["impact"] == "partial"),
    }
    methods = ["Model", "EPSS", "CVSS >= 9"]
    lines = ["| CISA assessment | CVEs | " + " | ".join(f"{m} flags" for m in methods) + " |",
             "|---|---:|" + "---:|" * len(methods)]
    for name, mask in groups.items():
        g = j[mask]
        cells = " | ".join(f"{g[m].mean():.1%}" if len(g) else "n/a" for m in methods)
        lines.append(f"| {name} | {len(g):,} | {cells} |")
    table = "\n".join(lines)
    missed = int((severe & ~j["Model"]).sum())
    note = (f"The model dismissed {missed:,} CVEs that CISA rates automatable with total impact "
            f"({missed / max(int(severe.sum()), 1):.1%} of that group).")
    print(table)
    print(note)

    (ROOT / "docs" / "ssvc_comparison.md").write_text(
        "# Comparison with CISA's SSVC assessments\n\n"
        "An outside check that needs no judgement from the author. CISA publishes SSVC decision points for CVEs "
        "([Vulnrichment](https://github.com/cisagov/vulnrichment), CC0). The table shows the share of each group "
        f"that is flagged when the model and EPSS each flag the top {BUDGET:.0%} of test CVEs. CVSS >= 9 flags "
        "whatever it flags.\n\n"
        f"{table}\n\n{note}\n\n"
        "## Limits\n\n"
        "- This is not the audit: these are test-set CVEs, not dismissed scan findings, and SSVC does not answer "
        "the rubric's question.\n"
        "- Not fully independent: the model uses CVSS fields, which overlap with automatable and impact.\n"
        "- Exploitation values can be updated after publication. They are not point-in-time.\n"
        "- CVEs in KEV are excluded, because KEV is the training target.\n"
        "- The data is CISA's assessment as downloaded; not every value is necessarily assigned by hand.\n",
        encoding="utf-8")


if __name__ == "__main__":
    main()
