import datetime
import json

import pandas as pd

from common import RAW, ROOT

TEST_START = pd.Timestamp("2024-01-01", tz="UTC")  # train = published before this
TEST_END = pd.Timestamp("2025-07-01", tz="UTC")    # test = published before this


def load_nvd() -> pd.DataFrame:
    rows = []
    with open(RAW / "nvd" / "cves.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            cv = r.get("cvss") or {}
            rows.append({
                "cve": r["id"],
                "published": r["published"],
                "last_modified": r.get("last_modified"),
                "status": r["status"],
                "description": r["description"],
                "cvss_vector": cv.get("vector"),
                "cvss_score": cv.get("score"),
                "cvss_version": cv.get("version"),
                "cvss_source": cv.get("source"),
                "cvss_type": cv.get("type"),
                "cwes": "|".join(r["cwes"]),
                "products": "|".join(r["products"]),
            })
    df = pd.DataFrame(rows)
    df["published"] = pd.to_datetime(df["published"], utc=True, format="ISO8601")
    df["last_modified"] = pd.to_datetime(df["last_modified"], utc=True, format="ISO8601")
    return df


def load_kev() -> tuple[pd.DataFrame, str]:
    raw = json.loads((RAW / "kev.json").read_text(encoding="utf-8"))
    kev = pd.DataFrame(raw["vulnerabilities"])[["cveID", "dateAdded"]]
    kev.columns = ["cve", "kev_date_added"]
    kev["kev_date_added"] = pd.to_datetime(kev["kev_date_added"], utc=True)
    return kev.drop_duplicates("cve"), raw.get("catalogVersion", "unknown")


def main() -> None:
    df = load_nvd().drop_duplicates("cve")
    n_nvd = len(df)
    rejected = (df["status"] == "Rejected") | df["description"].str.startswith("** REJECT")
    df = df[~rejected].copy()
    n_valid = len(df)

    kev, kev_version = load_kev()
    df = df.merge(kev, on="cve", how="left")
    df["kev_ever"] = df["kev_date_added"].notna()
    print(f"KEV catalog {kev_version}: {len(kev)} entries, {int(df['kev_ever'].sum())} matched to NVD records")

    df["split"] = "excluded"
    df.loc[df["published"] < TEST_START, "split"] = "train"
    df.loc[(df["published"] >= TEST_START) & (df["published"] < TEST_END), "split"] = "test"

    # Train labels use only what was known at the cutoff; test labels use KEV as downloaded.
    df["label"] = df["kev_ever"].astype(int)
    tr = df["split"] == "train"
    df.loc[tr, "label"] = (df.loc[tr, "kev_date_added"] < TEST_START).astype(int)

    n_excluded = int((df["split"] == "excluded").sum())
    df = df[df["split"] != "excluded"].sort_values("published").reset_index(drop=True)

    out_dir = ROOT / "data" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out_dir / "dataset.parquet", index=False)

    meta = {
        "built_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "kev_catalog_version": kev_version,
        "nvd_records": n_nvd,
        "rejected_removed": n_nvd - n_valid,
        "after_rejected": n_valid,
        "excluded_by_date": n_excluded,
        "in_splits": len(df),
        "train_before": str(TEST_START.date()),
        "test_before": str(TEST_END.date()),
    }
    (out_dir / "dataset_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))

    g = df.groupby("split")
    summary = pd.DataFrame({
        "cves": g.size(),
        "positives": g["label"].sum(),
        "base_rate_%": (g["label"].mean() * 100).round(3),
        "has_cvss_%": (g["cvss_score"].apply(lambda s: s.notna().mean()) * 100).round(1),
        "has_cwe_%": (g["cwes"].apply(lambda s: (s != "").mean()) * 100).round(1),
        "has_products_%": (g["products"].apply(lambda s: (s != "").mean()) * 100).round(1),
    })
    print(summary.to_string())
    print("\nCVSS metric type by split:")
    print(df.groupby("split")["cvss_type"].value_counts(dropna=False).unstack(fill_value=0).to_string())
    print("\nCVSS version by split:")
    print(df.groupby("split")["cvss_version"].value_counts(dropna=False).unstack(fill_value=0).to_string())


if __name__ == "__main__":
    main()