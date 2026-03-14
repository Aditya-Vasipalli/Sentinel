"""
Anomaly detection using PyOD.

Extracts UEBA features from events then scores anomalies
using an ensemble of IsolationForest + ECOD.
"""

from __future__ import annotations

from typing import Any
import numpy as np
import pandas as pd
from pyod.models.iforest import IForest
from pyod.models.ecod import ECOD

from src.models.event import NormalizedEvent


# ─── UEBA Feature Extraction ─────────────────────────────

def extract_ueba_features(
    event: NormalizedEvent,
    baseline_events: list[dict],
) -> dict[str, float]:
    """
    Extract behavioral features for a single event
    compared against the user's historical baseline.

    Features:
    - login_frequency: logins in last hour vs baseline avg
    - failed_login_ratio: recent failed / total recent
    - time_deviation: how unusual is this hour for the user
    - new_source: is the src_ip new for this user (0 or 1)
    - action_rarity: has the user done this action before (0-1)
    - access_velocity: events per minute vs baseline
    """
    features = {}
    user = event.user or "unknown"

    if not baseline_events:
        # No baseline = everything is "novel"
        return {
            "login_frequency_ratio": 1.0,
            "failed_login_ratio": 0.0,
            "time_deviation": 0.5,
            "new_source": 1.0,
            "action_rarity": 1.0,
            "access_velocity_ratio": 1.0,
        }

    df = pd.DataFrame(baseline_events)

    # Login frequency ratio
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        recent = df[df["timestamp"] > pd.Timestamp.utcnow() - pd.Timedelta(hours=1)]
        avg_hourly = len(df) / max((pd.Timestamp.utcnow() - df["timestamp"].min()).total_seconds() / 3600, 1)
        features["login_frequency_ratio"] = len(recent) / max(avg_hourly, 1)
    else:
        features["login_frequency_ratio"] = 1.0

    # Failed login ratio
    if "outcome" in df.columns:
        recent_outcomes = df.tail(20)["outcome"]
        failed = (recent_outcomes == "failure").sum()
        features["failed_login_ratio"] = failed / max(len(recent_outcomes), 1)
    else:
        features["failed_login_ratio"] = 0.0

    # Time deviation (is this hour unusual?)
    if "timestamp" in df.columns and not df["timestamp"].isna().all():
        hours = df["timestamp"].dt.hour
        event_hour = event.timestamp.hour
        hour_counts = hours.value_counts(normalize=True)
        features["time_deviation"] = 1.0 - hour_counts.get(event_hour, 0.0)
    else:
        features["time_deviation"] = 0.5

    # New source IP?
    if "src_ip" in df.columns and event.src_ip:
        known_ips = set(df["src_ip"].dropna().unique())
        features["new_source"] = 0.0 if event.src_ip in known_ips else 1.0
    else:
        features["new_source"] = 1.0

    # Action rarity
    if "action" in df.columns:
        action_counts = df["action"].value_counts(normalize=True)
        features["action_rarity"] = 1.0 - action_counts.get(event.action, 0.0)
    else:
        features["action_rarity"] = 1.0

    # Access velocity (events per minute in last 10 min vs baseline)
    if "timestamp" in df.columns and not df["timestamp"].isna().all():
        last_10_min = df[df["timestamp"] > pd.Timestamp.utcnow() - pd.Timedelta(minutes=10)]
        recent_rate = len(last_10_min) / 10.0
        total_hours = max((pd.Timestamp.utcnow() - df["timestamp"].min()).total_seconds() / 3600, 1)
        baseline_rate = (len(df) / total_hours) / 60.0  # per minute
        features["access_velocity_ratio"] = recent_rate / max(baseline_rate, 0.01)
    else:
        features["access_velocity_ratio"] = 1.0

    return features


# ─── Anomaly Scoring ──────────────────────────────────────

class AnomalyDetector:
    """
    Ensemble anomaly detector using PyOD.
    Combines IsolationForest (tree-based) + ECOD (distribution-based)
    for robustness.
    """

    def __init__(self, contamination: float = 0.1):
        self.contamination = contamination
        self.iforest = IForest(contamination=contamination, random_state=42)
        self.ecod = ECOD(contamination=contamination)
        self.is_fitted = False
        self.feature_names: list[str] = []

    def fit(self, feature_matrix: np.ndarray | pd.DataFrame):
        """Train on historical normal data."""
        if isinstance(feature_matrix, pd.DataFrame):
            self.feature_names = list(feature_matrix.columns)
            feature_matrix = feature_matrix.values

        self.iforest.fit(feature_matrix)
        self.ecod.fit(feature_matrix)
        self.is_fitted = True

    def score(self, features: dict[str, float]) -> tuple[float, list[str]]:
        """
        Score a single event's features.

        Returns:
            (anomaly_score, anomaly_labels)
            - anomaly_score: 0.0 (normal) to 1.0 (very anomalous)
            - anomaly_labels: which features are most anomalous
        """
        feature_values = np.array(list(features.values())).reshape(1, -1)

        if not self.is_fitted:
            # Not trained yet — use heuristic scoring
            return self._heuristic_score(features)

        # Get scores from both models (higher = more anomalous)
        iforest_score = self.iforest.decision_function(feature_values)[0]
        ecod_score = self.ecod.decision_function(feature_values)[0]

        # Normalize to 0-1 range using sigmoid-like transform
        score = self._normalize_score((iforest_score + ecod_score) / 2)

        # Find which features contribute most to anomaly
        labels = self._identify_anomalous_features(features)

        return score, labels

    def _heuristic_score(self, features: dict[str, float]) -> tuple[float, list[str]]:
        """
        Simple heuristic scoring when model isn't trained.
        Uses reasonable thresholds for UEBA features.
        """
        score = 0.0
        labels = []

        thresholds = {
            "login_frequency_ratio": (3.0, "unusual login frequency"),
            "failed_login_ratio": (0.5, "high failed login rate"),
            "time_deviation": (0.8, "unusual time of activity"),
            "new_source": (0.5, "new source IP"),
            "action_rarity": (0.8, "rare action for user"),
            "access_velocity_ratio": (5.0, "high access velocity"),
        }

        signals = 0
        for key, (threshold, label) in thresholds.items():
            val = features.get(key, 0.0)
            if val > threshold:
                signals += 1
                labels.append(label)
                score += min(val / threshold, 2.0) * (1 / len(thresholds))

        score = min(score, 1.0)
        return score, labels

    def _normalize_score(self, raw_score: float) -> float:
        """Normalize raw anomaly score to 0-1 range."""
        # Sigmoid normalization
        return 1.0 / (1.0 + np.exp(-raw_score))

    def _identify_anomalous_features(
        self, features: dict[str, float], top_n: int = 3
    ) -> list[str]:
        """Identify which features are most anomalous."""
        labels = []
        feature_labels = {
            "login_frequency_ratio": "unusual login frequency",
            "failed_login_ratio": "high failed login rate",
            "time_deviation": "unusual time of activity",
            "new_source": "new source IP",
            "action_rarity": "rare action for user",
            "access_velocity_ratio": "high access velocity",
        }
        # Sort by value descending, take top N
        sorted_features = sorted(features.items(), key=lambda x: x[1], reverse=True)
        for key, val in sorted_features[:top_n]:
            if key in feature_labels and val > 0.5:
                labels.append(feature_labels[key])
        return labels
