# %% Setup
import gc
import glob
import json
import os
import time

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import average_precision_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

SEED, MAX_LEN, EPOCHS = 0, 256, 3
NEG_PER_EPOCH, BS, LR = 20_000, 32, 3e-5
MODELS = {  # cheapest first; results are saved after each model
    "distilbert": "distilbert-base-uncased",
    "roberta": "roberta-base",
    "securebert": "ehsanaghaei/SecureBERT",
    "deberta": "microsoft/deberta-v3-base",
}
RUN = ["distilbert", "roberta", "securebert", "deberta"]
VAL_START = pd.Timestamp("2023-01-01", tz="UTC")
dev = torch.device("cuda")
OUT = "/kaggle/working/out"
os.makedirs(OUT, exist_ok=True)
print(torch.cuda.get_device_name(0))

train = pd.read_parquet(glob.glob("/kaggle/input/**/train.parquet", recursive=True)[0])
test = pd.read_parquet(glob.glob("/kaggle/input/**/test.parquet", recursive=True)[0])
y_all = train["label"].to_numpy()
pub = pd.to_datetime(train["published"], utc=True)
fit_rows = np.where(pub < VAL_START)[0]
val_rows = np.where(pub >= VAL_START)[0]
print(len(train), int(y_all.sum()), len(test), "| fit", len(fit_rows), "val", len(val_rows))

tok = train_ids = test_ids = None  # set per model below

# %% Helpers
def pad(seqs):
    L = max(len(s) for s in seqs)
    x = torch.full((len(seqs), L), tok.pad_token_id, dtype=torch.long)
    m = torch.zeros((len(seqs), L), dtype=torch.long)
    for i, s in enumerate(seqs):
        x[i, :len(s)] = torch.tensor(s)
        m[i, :len(s)] = 1
    return x.to(dev), m.to(dev)


@torch.no_grad()
def predict(model, ids, bs=256):
    model.eval()
    order = np.argsort([len(s) for s in ids])
    out = np.zeros(len(ids), dtype=np.float32)
    for i in range(0, len(ids), bs):
        b = order[i:i + bs]
        x, m = pad([ids[j] for j in b])
        with torch.autocast("cuda", dtype=torch.float16):
            lg = model(input_ids=x, attention_mask=m).logits.float()
        out[b] = (lg[:, 1] - lg[:, 0]).cpu().numpy()
    return out


def run(name, tag, idx_rows, epochs, val=None):
    rng = np.random.default_rng(SEED)
    torch.manual_seed(SEED)
    model = AutoModelForSequenceClassification.from_pretrained(name, num_labels=2).float().to(dev)
    n_params = sum(p.numel() for p in model.parameters())
    pos = idx_rows[y_all[idx_rows] == 1]
    neg = idx_rows[y_all[idx_rows] == 0]
    total = epochs * ((len(pos) + NEG_PER_EPOCH + BS - 1) // BS)
    opt = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=0.01)
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * total), total)
    scaler = torch.amp.GradScaler("cuda")
    hist, secs, bad = [], [], 0
    for ep in range(epochs):
        t0 = time.time()
        rows = np.concatenate([pos, rng.choice(neg, NEG_PER_EPOCH, replace=False)])
        rng.shuffle(rows)
        model.train()
        losses = []
        for i in range(0, len(rows), BS):
            b = rows[i:i + BS]
            x, m = pad([train_ids[j] for j in b])
            t = torch.tensor(y_all[b], dtype=torch.long, device=dev)
            with torch.autocast("cuda", dtype=torch.float16):
                loss = model(input_ids=x, attention_mask=m, labels=t).loss
            if not torch.isfinite(loss):
                bad += 1
            opt.zero_grad()
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            losses.append(loss.item())
        secs.append(time.time() - t0)
        msg = f"[{tag}] epoch {ep + 1}/{epochs}: loss {np.nanmean(losses):.4f}, {secs[-1]:.0f}s"
        if val is not None:
            ap = average_precision_score(y_all[val], predict(model, [train_ids[j] for j in val]))
            hist.append(ap)
            msg += f", validation PR-AUC {ap:.4f}"
        print(msg, flush=True)
        torch.save(model.state_dict(), f"/kaggle/working/ckpt_{tag}_ep{ep + 1}.pt")
    return model, hist, secs, n_params, bad


# %% Run every model with the same protocol
import gc; gc.collect(); torch.cuda.empty_cache()
RUN = ["deberta"]

for key in RUN:
    name = MODELS[key]
    print(f"\n===== {key}: {name} =====")
    t_start = time.time()
    torch.cuda.reset_peak_memory_stats()
    tok = AutoTokenizer.from_pretrained(name)
    train_ids = tok(train["text"].tolist(), truncation=True, max_length=MAX_LEN)["input_ids"]
    test_ids = tok(test["text"].tolist(), truncation=True, max_length=MAX_LEN)["input_ids"]

    # run 1: pick the epoch on 2023 validation (fit on CVEs published before 2023)
    m1, hist, _, n_params, bad1 = run(name, f"{key}_val", fit_rows, EPOCHS, val_rows)
    best_ep = int(np.argmax(hist)) + 1
    print(f"validation PR-AUC by epoch {[round(h, 4) for h in hist]} -> best epoch {best_ep}")
    del m1
    # run 2: retrain on all train data, score test with the chosen epoch
    m2, _, secs, _, bad2 = run(name, f"{key}_final", np.arange(len(train)), EPOCHS)
    m2.load_state_dict(torch.load(f"/kaggle/working/ckpt_{key}_final_ep{best_ep}.pt"))
    score = predict(m2, test_ids)

    pd.DataFrame({"cve": test["cve"], "score": score}).to_csv(f"{OUT}/{key}.csv", index=False)
    meta = {"key": key, "model": name, "params_M": round(n_params / 1e6, 1), "max_len": MAX_LEN,
            "epochs": EPOCHS, "batch_size": BS, "lr": LR, "neg_per_epoch": NEG_PER_EPOCH, "seed": SEED,
            "val_pr_auc_by_epoch": [round(h, 4) for h in hist], "best_epoch": best_ep,
            "sec_per_epoch": round(float(np.mean(secs)), 1),
            "peak_gpu_gb": round(torch.cuda.max_memory_allocated() / 1e9, 2),
            "total_min": round((time.time() - t_start) / 60, 1), "nonfinite_losses": bad1 + bad2}
    json.dump(meta, open(f"{OUT}/{key}.json", "w"), indent=2)
    print(meta)

    del m2
    for f in glob.glob(f"/kaggle/working/ckpt_{key}_*.pt"):
        os.remove(f)  # checkpoints are large; the CSV and JSON are what we keep
    gc.collect()
    torch.cuda.empty_cache()