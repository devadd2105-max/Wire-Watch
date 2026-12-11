"""Compare rules, the anomaly detector and the classifier on unseen days.

Training uses simulated days 1-3. Testing uses days 11-12, which have
different hosts acting up at different times. A second experiment hides one
attack type from the classifier's training to see what happens to something
genuinely new.
"""

from __future__ import annotations

from collections import defaultdict

import numpy as np

from .attack_map import TECHNIQUES
from .features import window_rows
from .model import AnomalyDetector, Classifier
from .rules import apply_rules
from .simulate import simulate

TRAIN_DAYS = [1, 2, 3]
TEST_DAYS = [11, 12]


def build(days: list[int], kinds: list[str] | None = None) -> list[dict]:
    rows: list[dict] = []
    for d in days:
        rows += window_rows(simulate(seed=d, kinds=kinds))
    return rows


def prf(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def recall_by_technique(rows: list[dict], y_pred: np.ndarray) -> dict[str, float]:
    hit, total = defaultdict(int), defaultdict(int)
    for r, p in zip(rows, y_pred):
        if r["label"]:
            total[r["technique"]] += 1
            hit[r["technique"]] += int(p)
    return {t: hit[t] / total[t] for t in sorted(total)}


def run() -> dict:
    train = build(TRAIN_DAYS)
    test = build(TEST_DAYS)
    y = np.array([r["label"] for r in test])

    rules_pred = np.array([1 if apply_rules(r) else 0 for r in test])
    anomaly = AnomalyDetector().fit([r for r in train if not r["label"]])
    anomaly_pred = anomaly.predict(test)
    clf = Classifier().fit(train)
    clf_pred = clf.predict(test)

    techs = clf.predict_technique(test)
    attacks = [(r["technique"], t) for r, t in zip(test, techs) if r["label"] and t]
    naming = sum(a == b for a, b in attacks) / len(attacks) if attacks else 0.0

    results = {
        "train_windows": len(train), "test_windows": len(test), "test_attack_windows": int(y.sum()),
        "methods": {
            "Rules": (prf(y, rules_pred), recall_by_technique(test, rules_pred)),
            "Anomaly detector": (prf(y, anomaly_pred), recall_by_technique(test, anomaly_pred)),
            "Classifier": (prf(y, clf_pred), recall_by_technique(test, clf_pred)),
        },
        "naming_accuracy": naming,
        "top_features": clf.top_features(),
    }

    # Unseen-attack experiment: the classifier never sees DNS tunnelling.
    hidden = "T1071.004"
    seen = [k for k in TECHNIQUES if k != hidden]
    train_wo = build(TRAIN_DAYS, kinds=seen)
    clf_wo = Classifier().fit(train_wo)
    anomaly_wo = AnomalyDetector().fit([r for r in train_wo if not r["label"]])
    results["unseen"] = {
        "technique": hidden,
        "Classifier": recall_by_technique(test, clf_wo.predict(test)).get(hidden, 0.0),
        "Anomaly detector": recall_by_technique(test, anomaly_wo.predict(test)).get(hidden, 0.0),
        "Rules": recall_by_technique(test, rules_pred).get(hidden, 0.0),
    }
    return results


def to_markdown(res: dict) -> str:
    lines = [
        "# Wire-Watch evaluation",
        "",
        f"Trained on simulated days {TRAIN_DAYS}, tested on days {TEST_DAYS}.",
        f"Test set: {res['test_windows']} host windows of 5 minutes, "
        f"{res['test_attack_windows']} of them containing an attack.",
        "",
        "## Overall",
        "",
        "| Method | Precision | Recall | F1 | False alarms |",
        "|---|---|---|---|---|",
    ]
    for name, (m, _) in res["methods"].items():
        lines.append(f"| {name} | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} | {m['fp']} |")
    techs = sorted({t for _, (_, per) in res["methods"].items() for t in per})
    lines += ["", "## Recall by ATT&CK technique", "",
              "| Technique | " + " | ".join(res["methods"]) + " |",
              "|---|" + "---|" * len(res["methods"])]
    for t in techs:
        cells = [f"{per.get(t, 0):.2f}" for _, (_, per) in res["methods"].items()]
        lines.append(f"| {t} {TECHNIQUES[t]['name']} | " + " | ".join(cells) + " |")
    u = res["unseen"]
    lines += [
        "",
        f"The classifier named the right technique for {res['naming_accuracy']:.0%} of the attacks it caught.",
        "",
        "Features the classifier leaned on most: "
        + ", ".join(f"{n} ({w})" for n, w in res["top_features"]) + ".",
        "",
        "## An attack the classifier never saw",
        "",
        f"With {u['technique']} ({TECHNIQUES[u['technique']]['name']}) left out of training:",
        "",
        f"- Classifier recall on it: {u['Classifier']:.2f}",
        f"- Anomaly detector recall on it: {u['Anomaly detector']:.2f}",
        f"- Rules recall on it: {u['Rules']:.2f}",
        "",
    ]
    return "\n".join(lines)
