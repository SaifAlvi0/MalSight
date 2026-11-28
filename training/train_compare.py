"""Train several models on the same tables and compare them fairly.

    python training/train_compare.py data/ml_lab/tables/ember2018 data/ml_lab/runs/ember2018

Three separate parts, in time order: the models learn from the oldest rows, the
decision thresholds are chosen on the newest training period (validation), and
every reported number comes from the later test period.
"""
from __future__ import annotations

import argparse
import csv
import json
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

SEED = 42
WIDE_FEATURES, WIDE_ROWS = 500, 100_000     # scaling copies the table, so wide tables are capped for these models
ALL = ("logistic", "forest", "xgboost", "lightgbm", "neural")


def squash(X):
    """Calm very large counts before a linear model or neural network sees them."""
    return np.sign(X) * np.log1p(np.abs(X))


def scaled(model):
    return make_pipeline(FunctionTransformer(squash), StandardScaler(), model)


def fit(name, Xtr, ytr, Xva, yva, quick):
    if name == "logistic":
        return scaled(LogisticRegression(max_iter=300)).fit(Xtr, ytr)
    if name == "forest":
        return RandomForestClassifier(n_estimators=60 if quick else 300, min_samples_leaf=2, max_samples=0.5,
                                      n_jobs=-1, random_state=SEED).fit(Xtr, ytr)
    if name == "neural":
        return scaled(MLPClassifier((128, 64), batch_size=1024, early_stopping=True, n_iter_no_change=3,
                                    max_iter=4 if quick else 40, random_state=SEED)).fit(Xtr, ytr)
    if name == "xgboost":
        from xgboost import XGBClassifier
        model = XGBClassifier(n_estimators=100 if quick else 1500, max_depth=8, learning_rate=0.1, subsample=0.9,
                              colsample_bytree=0.8, tree_method="hist", eval_metric="auc",
                              early_stopping_rounds=40, n_jobs=-1, random_state=SEED)
        return model.fit(Xtr, ytr, eval_set=[(Xva, yva)], verbose=False)
    if name == "lightgbm":
        import lightgbm as lgb
        model = lgb.LGBMClassifier(n_estimators=100 if quick else 1500, num_leaves=64, learning_rate=0.1,
                                   min_child_samples=100, subsample=0.9, subsample_freq=1, colsample_bytree=0.9,
                                   n_jobs=-1, random_state=SEED, verbose=-1)
        return model.fit(Xtr, ytr, eval_set=[(Xva, yva)], eval_metric="auc",
                         callbacks=[lgb.early_stopping(40, verbose=False)])
    raise ValueError(name)


def score(model, X, step=50_000):
    return np.concatenate([model.predict_proba(X[i:i + step])[:, 1] for i in range(0, len(X), step)])


def threshold_for(benign_scores, rate):
    """Lowest threshold that keeps false alarms at or below ``rate``."""
    ordered = np.sort(np.asarray(benign_scores, dtype=np.float64))
    allowed = int(len(ordered) * rate)
    return float(np.nextafter(ordered[len(ordered) - 1 - allowed], 2.0))


def time_split(y, t, share=0.1):
    """(older, newest) masks: the newest periods with at least ``share`` of the rows and both classes."""
    for period in sorted(np.unique(t), reverse=True):
        late = t >= period
        if late.mean() >= share and len(np.unique(y[late])) == 2:
            if len(np.unique(y[~late])) == 2:
                return ~late, late
            break
    raise SystemExit("Could not make a time-ordered validation set from this table.")


def measure(yte, pte, benign_validation):
    guess = pte >= 0.5
    row = {"roc_auc": roc_auc_score(yte, pte), "pr_auc": average_precision_score(yte, pte),
           "accuracy": accuracy_score(yte, guess), "precision": precision_score(yte, guess, zero_division=0),
           "recall": recall_score(yte, guess), "f1": f1_score(yte, guess), "brier": brier_score_loss(yte, pte)}
    tn, fp, fn, tp = confusion_matrix(yte, guess).ravel()
    row.update(true_neg=int(tn), false_pos=int(fp), false_neg=int(fn), true_pos=int(tp))
    for label, rate in (("1pct", 0.01), ("0.1pct", 0.001)):
        cut = threshold_for(benign_validation, rate)
        row[f"threshold_{label}"] = cut
        row[f"recall_at_{label}"] = float((pte[yte == 1] >= cut).mean())
        row[f"real_false_alarms_{label}"] = float((pte[yte == 0] >= cut).mean())
    return {k: v if isinstance(v, int) else float(v) for k, v in row.items()}


def graphs(out, yte, scores, results):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:  # noqa: BLE001 - graphs are optional
        print("matplotlib is not installed: no graphs drawn")
        return
    fig, ax = plt.subplots(figsize=(7, 5))
    for name, p in scores.items():
        fpr, tpr, _ = roc_curve(yte, p)
        ax.plot(np.maximum(fpr, 1e-5), tpr, label=f"{name} (AUC {results[name]['roc_auc']:.4f})")
    ax.set(xscale="log", xlim=(1e-4, 1), xlabel="False alarm rate (log scale)", ylabel="Malware caught",
           title="ROC on the later test period")
    ax.grid(alpha=.3)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(out / "roc.png", dpi=160)
    plt.close(fig)
    for name in scores:
        r = results[name]
        grid = np.array([[r["true_neg"], r["false_pos"]], [r["false_neg"], r["true_pos"]]])
        fig, ax = plt.subplots(figsize=(4, 3.6))
        ax.imshow(grid, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{grid[i, j]:,}", ha="center", va="center",
                        color="white" if grid[i, j] > grid.max() / 2 else "black")
        ax.set(xticks=[0, 1], yticks=[0, 1], xticklabels=["benign", "malware"], yticklabels=["benign", "malware"],
               xlabel="Model says", ylabel="Truth", title=name)
        fig.tight_layout()
        fig.savefig(out / f"confusion_{name}.png", dpi=160)
        plt.close(fig)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tables", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--models", nargs="+", choices=ALL, default=list(ALL))
    ap.add_argument("--quick", action="store_true", help="60,000 rows and small models: a check, not a result")
    args = ap.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)

    def load(name):
        return np.load(args.tables / f"{name}.npy")

    X, y, t = load("X_train"), load("y_train"), load("t_train")
    Xte, yte = load("X_test"), load("y_test")
    early, late = time_split(y, t)
    rng = np.random.default_rng(SEED)
    pick = np.flatnonzero(early)
    if args.quick:
        pick = rng.choice(pick, min(60_000, len(pick)), replace=False)
    pick = rng.permutation(pick)
    Xtr, ytr, Xva, yva = X[pick], y[pick], X[late], y[late]
    del X
    print(f"learn {len(ytr):,}  validate {len(yva):,} (newest)  test {len(yte):,} (later)  "
          f"features {Xtr.shape[1]}", flush=True)

    challenge = load("X_challenge") if (args.tables / "X_challenge.npy").is_file() else None
    results, scores = {}, {}
    for name in args.models:
        started = time.time()
        rows = len(ytr)
        if name in ("logistic", "neural") and Xtr.shape[1] > WIDE_FEATURES:
            rows = min(rows, WIDE_ROWS)           # rows are already in random order
        try:
            model = fit(name, Xtr[:rows], ytr[:rows], Xva, yva, args.quick)
        except (ImportError, OSError) as exc:
            print(f"{name:<9} skipped: {exc}", flush=True)
            continue
        pva, pte = score(model, Xva), score(model, Xte)
        row = measure(yte, pte, pva[yva == 0])
        row["rows_learned"] = rows
        row["train_minutes"] = round((time.time() - started) / 60, 2)
        if challenge is not None:
            row["challenge_caught_at_1pct"] = float((score(model, challenge) >= row["threshold_1pct"]).mean())
        results[name], scores[name] = row, pte
        joblib.dump(model, args.output / f"{name}.joblib", compress=3)
        print(f"{name:<9} AUC {row['roc_auc']:.4f}  F1 {row['f1']:.4f}  recall@1% {row['recall_at_1pct']:.4f} "
              f"(real false alarms {row['real_false_alarms_1pct']:.2%})  {row['train_minutes']} min", flush=True)
    if not results:
        raise SystemExit("No model could be trained.")

    columns = list(next(iter(results.values())))
    with open(args.output / "results.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["model", *columns])
        for name, row in results.items():
            writer.writerow([name, *[round(row[c], 5) for c in columns]])
    (args.output / "results.json").write_text(json.dumps(
        {"quick": args.quick, "rows": {"learn": len(ytr), "validate": len(yva), "test": len(yte)},
         "features": int(Xtr.shape[1]), "results": results}, indent=2), encoding="utf-8")
    graphs(args.output, yte, scores, results)
    print("Saved in", args.output)


if __name__ == "__main__":
    main()
