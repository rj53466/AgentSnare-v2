"""Train the attribution model from lab-labelled sessions (Phase 5.5).
  1. Run the agent matrix against a lab honeypot with AGENTSNARE_LABEL_MODE=1 and an `X-Label: {"harness":..,"model":..}` header.
  2. python -m eval.train_attrib --db app.db --out models/attrib-v1.pkl
Writes <out>, <out>.sha256 (the engine refuses a model whose hash does not match) and <out>.json (CV accuracy, confusion matrix).
Evaluation is stratified k-fold over SESSIONS; for the date-held-out split the spec asks for, record the matrix in two batches and pass --holdout-after <ts>.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
import sys

from app import attrib, store

FAMILY = (("claude", "claude"), ("gpt", "gpt"), ("o1", "gpt"), ("o3", "gpt"), ("o4", "gpt"), ("codex", "gpt"), ("gemini", "gemini"),
          ("llama", "llama"), ("qwen", "qwen"), ("deepseek", "deepseek"))


def family_of(model):
    m = (model or "").lower()
    return next((fam for key, fam in FAMILY if key in m), "unknown")


def load_rows(conn):
    X, yh, yf, ts = [], [], [], []
    for r in conn.execute("SELECT f.sid, f.label, s.first_ts FROM session_features f JOIN sessions s USING (sid) WHERE f.label IS NOT NULL ORDER BY s.first_ts, f.sid"):
        lab = json.loads(r["label"])
        if not lab.get("harness"):
            continue
        feat, _ = attrib.features(conn, r["sid"])
        X.append([float(feat[k]) for k in attrib.FEATURES])
        yh.append(lab["harness"])
        yf.append(family_of(lab.get("model")))
        ts.append(r["first_ts"] or 0)
    return X, yh, yf, ts


def fit(X, y, folds=5, holdout=None):
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import confusion_matrix
    from sklearn.model_selection import StratifiedKFold

    counts = Counter(y)
    if len(counts) < 2 or min(counts.values()) < 3:
        raise SystemExit("training needs at least two classes and three training sessions per class")
    k = min(folds, min(counts.values()))

    def calibrated(targets):
        base = HistGradientBoostingClassifier(max_iter=120, learning_rate=0.1, random_state=7,
                                              min_samples_leaf=max(2, min(20, len(targets) // 10)))
        return CalibratedClassifierCV(base, method="isotonic" if len(targets) >= 100 else "sigmoid",
                                      cv=min(folds, min(Counter(targets).values())))

    def metrics(actual, predicted):
        labels = sorted(set(actual) | set(predicted))
        return {"accuracy": round(sum(a == b for a, b in zip(actual, predicted)) / len(actual), 3),
                "labels": labels, "confusion_matrix": confusion_matrix(actual, predicted, labels=labels).tolist(),
                "n": len(actual)}

    predictions = [None] * len(y)
    for train, valid in StratifiedKFold(k, shuffle=True, random_state=7).split(X, y):
        targets = [y[i] for i in train]
        fitted = calibrated(targets).fit([X[i] for i in train], targets)
        for i, prediction in zip(valid, fitted.predict([X[i] for i in valid])):
            predictions[i] = prediction

    report = metrics(y, predictions)
    report["cv_accuracy"] = report.pop("accuracy")
    report["cv_folds"] = k
    clf = calibrated(y).fit(X, y)
    if holdout:
        held_x, held_y = holdout
        report["holdout"] = metrics(held_y, clf.predict(held_x))
    return clf, report


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="app.db")
    ap.add_argument("--out", default="models/attrib-v1.pkl")
    ap.add_argument("--threshold", type=float, default=0.6)
    ap.add_argument("--holdout-after", type=float, metavar="UNIX_TIMESTAMP",
                    help="Evaluate on sessions starting at or after this UTC timestamp")
    ap.add_argument("--check-only", action="store_true", help="Print label coverage without fitting or writing artifacts")
    a = ap.parse_args(argv)
    if not 0 <= a.threshold <= 1:
        ap.error("--threshold must be between 0 and 1")
    if not os.path.isfile(a.db):
        ap.error(f"labelled SQLite database not found: {a.db}")
    conn = store.connect(a.db, readonly=True)
    try:
        X, yh, yf, timestamps = load_rows(conn)
    finally:
        conn.close()
    train = list(range(len(X)))
    held = []
    if a.holdout_after is not None:
        train = [i for i, ts in enumerate(timestamps) if ts < a.holdout_after]
        held = [i for i, ts in enumerate(timestamps) if ts >= a.holdout_after]
        if not a.check_only and (not train or not held):
            ap.error("--holdout-after must leave sessions on both sides of the cutoff")

    if a.check_only:
        def counts(indexes):
            return {"sessions": len(indexes), "harness": dict(Counter(yh[i] for i in indexes)),
                    "model_family": dict(Counter(yf[i] for i in indexes))}
        print(json.dumps({"train": counts(train), "holdout": counts(held), "holdout_after": a.holdout_after}, indent=2))
        return 0
    if len(train) < 10:
        raise SystemExit(f"only {len(train)} labelled training sessions; collect more sessions first")

    def train_target(y):
        validation = ([X[i] for i in held], [y[i] for i in held]) if held else None
        return fit([X[i] for i in train], [y[i] for i in train], holdout=validation)

    ch, mh = train_target(yh)
    cf, mf = train_target(yf)
    model = {"features": attrib.FEATURES, "harness": ch, "family": cf, "threshold": a.threshold, "version": os.path.basename(a.out)}
    import pickle
    raw = pickle.dumps(model)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    open(a.out, "wb").write(raw)
    open(a.out + ".sha256", "w").write(hashlib.sha256(raw).hexdigest() + "\n")
    json.dump({"harness": mh, "model_family": mf, "features": attrib.FEATURES, "holdout_after": a.holdout_after}, open(a.out + ".json", "w"), indent=1)
    print(f"harness cv_accuracy={mh['cv_accuracy']}  model_family cv_accuracy={mf['cv_accuracy']}  -> {a.out}")


if __name__ == "__main__":
    sys.exit(main())
