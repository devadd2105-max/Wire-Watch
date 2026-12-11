"""Two machine-learning detectors.

* ``AnomalyDetector`` (Isolation Forest) learns only from normal traffic. It
  needs no attack examples, so it can notice attacks nobody labelled, but it
  also flags anything merely unusual.
* ``Classifier`` (Random Forest) learns from labelled attacks. It is sharper on
  attacks it has seen and can name the technique, but it may miss new ones.
"""

from __future__ import annotations

import pickle

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .features import FEATURES, matrix


class AnomalyDetector:
    def __init__(self, contamination: float = 0.01, seed: int = 0):
        self.model = IsolationForest(n_estimators=300, contamination=contamination, random_state=seed)

    def fit(self, normal_rows: list[dict]) -> "AnomalyDetector":
        self.model.fit(matrix(normal_rows))
        return self

    def score(self, rows: list[dict]) -> np.ndarray:
        """Higher means stranger."""
        return -self.model.score_samples(matrix(rows))

    def predict(self, rows: list[dict]) -> np.ndarray:
        return (self.model.predict(matrix(rows)) == -1).astype(int)


class Classifier:
    def __init__(self, seed: int = 0):
        self.model = RandomForestClassifier(
            n_estimators=300, class_weight="balanced", min_samples_leaf=2, random_state=seed)

    def fit(self, rows: list[dict]) -> "Classifier":
        y = [r["technique"] or "normal" for r in rows]
        self.model.fit(matrix(rows), y)
        return self

    def predict_technique(self, rows: list[dict]) -> list[str]:
        return [("" if p == "normal" else p) for p in self.model.predict(matrix(rows))]

    def predict(self, rows: list[dict]) -> np.ndarray:
        return np.array([1 if t else 0 for t in self.predict_technique(rows)])

    def top_features(self, n: int = 5) -> list[tuple[str, float]]:
        pairs = sorted(zip(FEATURES, self.model.feature_importances_), key=lambda p: -p[1])
        return [(name, round(float(w), 3)) for name, w in pairs[:n]]


def save(obj, path: str) -> None:
    with open(path, "wb") as fh:
        pickle.dump(obj, fh)


def load(path: str):
    """Only load model files you made yourself: pickle can run code."""
    with open(path, "rb") as fh:
        return pickle.load(fh)
