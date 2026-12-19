import pandas as pd

from common import ROOT
from text_utils import scrub

PROC = ROOT / "data" / "processed"
OUT = PROC / "kaggle"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    df = pd.read_parquet(PROC / "dataset.parquet",
                         columns=["cve", "published", "description", "split", "label"])
    df["text"] = df["description"].fillna("").map(scrub)
    empty = df["text"].str.strip() == ""
    print(f"descriptions empty after scrubbing: {int(empty.sum())}")
    df.loc[empty, "text"] = "no description"

    train = df[df["split"] == "train"][["cve", "published", "text", "label"]].reset_index(drop=True)
    test = df[df["split"] == "test"][["cve", "text"]].reset_index(drop=True)
    train.to_parquet(OUT / "train.parquet", index=False)
    test.to_parquet(OUT / "test.parquet", index=False)
    print(f"train: {len(train)} rows ({int(train['label'].sum())} positives), test: {len(test)} rows (no labels)")
    print(f"mean text length: {train['text'].str.split().str.len().mean():.0f} words")


if __name__ == "__main__":
    main()