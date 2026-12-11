"""Unsupervised ML threat profiling and anomaly detection engine.

Aggregates enriched honeypot events by source IP, extracts behavioral features,
scores outliers via IsolationForest, clusters command payloads with
TfidfVectorizer + KMeans, and computes 2D PCA coordinates for visualization.
"""

from __future__ import annotations

import json
import logging
import math
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import yaml
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

from src.notifier import SecurityNotifier

LOGGER = logging.getLogger("sentinelpot.ml_engine")

FEATURE_COLUMNS: list[str] = [
    "session_duration_sec",
    "auth_attempts",
    "avg_pass_entropy",
    "command_count",
    "avg_cmd_len",
    "abuse_score",
]


def load_ml_config(config_path: str = "config/settings.yaml") -> dict[str, Any]:
    """Load ML and logging paths from YAML config with resilient defaults."""
    defaults: dict[str, Any] = {
        "logging": {
            "raw_events_path": "logs/honeypot_events.jsonl",
            "enriched_events_path": "logs/enriched_events.jsonl",
        },
        "ml": {
            "contamination": 0.20,
            "n_clusters": 4,
            "random_state": 42,
            "min_samples_for_ml": 2,
        },
    }
    path = Path(config_path)
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as handle:
                loaded = yaml.safe_load(handle) or {}
            for section in ("logging", "ml"):
                if isinstance(loaded.get(section), dict):
                    defaults[section].update(loaded[section])
        except (OSError, yaml.YAMLError) as exc:
            LOGGER.warning("Could not parse %s; using ML defaults: %s", config_path, exc)
    return defaults


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character for a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def load_events_dataframe(
    enriched_path: str | Path,
    raw_fallback_path: str | Path | None = None,
) -> pd.DataFrame:
    """Read JSONL events into a DataFrame, tolerating missing/empty files and bad rows."""
    target = Path(enriched_path)
    if (not target.exists() or target.stat().st_size == 0) and raw_fallback_path is not None:
        fallback = Path(raw_fallback_path)
        if fallback.exists() and fallback.stat().st_size > 0:
            target = fallback

    if not target.exists() or target.stat().st_size == 0:
        return pd.DataFrame()

    records: list[dict[str, Any]] = []
    with target.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict) and parsed.get("src_ip"):
                    records.append(parsed)
            except json.JSONDecodeError:
                continue

    if not records:
        return pd.DataFrame()

    df = pd.DataFrame(records)
    if "timestamp" in df.columns:
        df["timestamp_dt"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    else:
        df["timestamp_dt"] = pd.NaT
    return df


def aggregate_attacker_profiles(events_df: pd.DataFrame) -> pd.DataFrame:
    """Group events by src_ip and compute behavioral, lexical, and OSINT features."""
    if events_df.empty or "src_ip" not in events_df.columns:
        return pd.DataFrame()

    profiles: list[dict[str, Any]] = []

    for src_ip, group in events_df.groupby("src_ip", sort=False):
        timestamps = group["timestamp_dt"].dropna()
        if len(timestamps) >= 2:
            duration_sec = float((timestamps.max() - timestamps.min()).total_seconds())
            last_seen = timestamps.max().isoformat()
        elif len(timestamps) == 1:
            duration_sec = 0.0
            last_seen = timestamps.iloc[0].isoformat()
        else:
            duration_sec = 0.0
            last_seen = ""

        event_types = group.get("event_type", pd.Series(dtype=str)).fillna("")
        auth_mask = event_types.isin(["auth_attempt", "auth_publickey"])
        cmd_mask = event_types == "shell_command"

        auth_rows = group[auth_mask]
        cmd_rows = group[cmd_mask]

        passwords = (
            auth_rows["password"].dropna().astype(str).tolist()
            if "password" in auth_rows.columns
            else []
        )
        entropies = [shannon_entropy(p) for p in passwords if p]
        avg_pass_entropy = float(np.mean(entropies)) if entropies else 0.0

        commands = (
            cmd_rows["command"].dropna().astype(str).tolist()
            if "command" in cmd_rows.columns
            else []
        )
        command_count = len(commands)
        avg_cmd_len = float(np.mean([len(c) for c in commands])) if commands else 0.0

        usernames = sorted(
            {
                str(u)
                for u in (
                    group["username"].dropna().tolist()
                    if "username" in group.columns
                    else []
                )
                if str(u).strip()
            }
        )

        abuse_series = (
            pd.to_numeric(group["abuse_score"], errors="coerce").dropna()
            if "abuse_score" in group.columns
            else pd.Series(dtype=float)
        )
        abuse_score = int(abuse_series.max()) if not abuse_series.empty else 0

        def _first_non_null(col: str, default: Any) -> Any:
            if col not in group.columns:
                return default
            valid = group[col].dropna()
            return valid.iloc[-1] if not valid.empty else default

        profiles.append(
            {
                "src_ip": str(src_ip),
                "event_count": int(len(group)),
                "session_duration_sec": round(max(0.0, duration_sec), 2),
                "auth_attempts": int(len(auth_rows)),
                "avg_pass_entropy": round(avg_pass_entropy, 3),
                "command_count": command_count,
                "avg_cmd_len": round(avg_cmd_len, 2),
                "abuse_score": abuse_score,
                "country": str(_first_non_null("country", "Unknown")),
                "country_iso": str(_first_non_null("country_iso", "XX")),
                "city": str(_first_non_null("city", "Unknown")),
                "latitude": _first_non_null("latitude", None),
                "longitude": _first_non_null("longitude", None),
                "asn_org": str(_first_non_null("asn_org", "Unknown ASN")),
                "usernames": ", ".join(usernames[:5]) if usernames else "—",
                "command_corpus": " ; ".join(commands),
                "last_seen": last_seen,
            }
        )

    return pd.DataFrame(profiles)


def run_ml_pipeline(
    events_df: pd.DataFrame,
    contamination: float = 0.20,
    n_clusters: int = 4,
    random_state: int = 42,
) -> pd.DataFrame:
    """Compute IsolationForest anomaly scores, TF-IDF KMeans clusters, and 2D PCA coordinates."""
    profiles = aggregate_attacker_profiles(events_df)
    if profiles.empty:
        return profiles

    n_samples = len(profiles)
    clipped_contamination = float(np.clip(contamination, 0.01, 0.50))

    # Feature matrix
    feature_matrix = profiles[FEATURE_COLUMNS].fillna(0.0).astype(float).to_numpy()

    # Handle single-sample edge case gracefully (len(df) < 2)
    if n_samples < 2:
        profiles["anomaly_score"] = 0.5 if int(profiles["command_count"].iloc[0]) > 0 else 0.1
        profiles["is_anomaly"] = bool(
            int(profiles["command_count"].iloc[0]) > 0
            or int(profiles["abuse_score"].iloc[0]) >= 80
        )
        profiles["classification"] = profiles["is_anomaly"].map(
            {True: "Anomalous Probe", False: "Routine Scanner"}
        )
        profiles["pca_x"] = 0.0
        profiles["pca_y"] = 0.0
        profiles["payload_cluster"] = 0
        profiles["payload_cluster_label"] = "Single Session"
        return profiles

    scaler = StandardScaler()
    scaled_features = scaler.fit_transform(feature_matrix)

    # 1. IsolationForest Anomaly Detection
    iso = IsolationForest(
        n_estimators=150,
        contamination=clipped_contamination,
        random_state=random_state,
    )
    preds = iso.fit_predict(scaled_features)  # -1 = outlier, 1 = inlier
    raw_scores = -iso.decision_function(scaled_features)  # higher = more anomalous
    min_s, max_s = float(np.min(raw_scores)), float(np.max(raw_scores))
    if max_s - min_s > 1e-9:
        norm_scores = (raw_scores - min_s) / (max_s - min_s)
    else:
        norm_scores = np.zeros_like(raw_scores)

    profiles["anomaly_score"] = np.round(norm_scores, 4)
    profiles["is_anomaly"] = preds == -1
    profiles["classification"] = profiles["is_anomaly"].map(
        {True: "Anomalous Probe", False: "Routine Scanner"}
    )

    # 2. 2D PCA Coordinate Projection (safe against zero-variance / low-rank edge cases)
    if np.allclose(scaled_features, 0.0):
        profiles["pca_x"] = 0.0
        profiles["pca_y"] = 0.0
    else:
        n_components = min(2, n_samples, scaled_features.shape[1])
        pca = PCA(n_components=n_components, random_state=random_state)
        coords = pca.fit_transform(scaled_features)
        profiles["pca_x"] = np.round(coords[:, 0], 4)
        profiles["pca_y"] = np.round(coords[:, 1], 4) if n_components >= 2 else 0.0

    # 3. Payload Clustering via TF-IDF + KMeans
    corpus = profiles["command_corpus"].fillna("").astype(str).tolist()
    non_empty_docs = [doc for doc in corpus if doc.strip()]
    unique_docs = len(set(non_empty_docs))

    if unique_docs >= 2:
        try:
            vectorizer = TfidfVectorizer(
                token_pattern=r"(?u)\b[\w./:-]+\b",
                max_features=200,
                lowercase=True,
            )
            tfidf_matrix = vectorizer.fit_transform(
                [doc if doc.strip() else "__no_commands__" for doc in corpus]
            )
            effective_k = min(max(2, n_clusters), tfidf_matrix.shape[0], unique_docs + 1)
            kmeans = KMeans(
                n_clusters=effective_k,
                n_init=10,
                random_state=random_state,
            )
            cluster_ids = kmeans.fit_predict(tfidf_matrix)
            profiles["payload_cluster"] = cluster_ids
            profiles["payload_cluster_label"] = _label_payload_clusters(profiles)
        except ValueError as exc:
            LOGGER.warning("TF-IDF/KMeans fallback triggered: %s", exc)
            profiles["payload_cluster"] = 0
            profiles["payload_cluster_label"] = "Credential Brute-Force"
    else:
        profiles["payload_cluster"] = 0
        profiles["payload_cluster_label"] = profiles["command_count"].apply(
            lambda count: "Interactive Shell" if int(count) > 0 else "Credential Brute-Force"
        )

    profiles = profiles.sort_values(
        by=["anomaly_score", "abuse_score", "event_count"],
        ascending=[False, False, False],
    ).reset_index(drop=True)
    return profiles


def _label_payload_clusters(profiles: pd.DataFrame) -> list[str]:
    """Assign human-readable labels to KMeans payload clusters based on dominant tokens."""
    cluster_names: dict[int, str] = {}
    for cid, group in profiles.groupby("payload_cluster"):
        joined = " ".join(group["command_corpus"].fillna("").astype(str)).lower()
        if not joined.strip():
            cluster_names[int(cid)] = "Credential Brute-Force"
        elif any(tok in joined for tok in ("wget", "curl", "chmod", "tftp", ".sh")):
            cluster_names[int(cid)] = "Dropper & Malware Staging"
        elif any(tok in joined for tok in ("/etc/passwd", "/etc/shadow", "cpuinfo", "uname")):
            cluster_names[int(cid)] = "Host Reconnaissance"
        else:
            cluster_names[int(cid)] = f"Interactive Cluster #{int(cid) + 1}"
    return [cluster_names.get(int(c), "Unclassified") for c in profiles["payload_cluster"]]


def analyze_logs(
    config_path: str = "config/settings.yaml",
    contamination: float | None = None,
    dispatch_alerts: bool = False,
) -> pd.DataFrame:
    """Load logs, execute ML pipeline, and optionally dispatch security alerts."""
    cfg = load_ml_config(config_path)
    events_df = load_events_dataframe(
        enriched_path=cfg["logging"]["enriched_events_path"],
        raw_fallback_path=cfg["logging"]["raw_events_path"],
    )
    if events_df.empty:
        LOGGER.warning("No events found to analyze.")
        return pd.DataFrame()

    effective_contamination = (
        float(contamination)
        if contamination is not None
        else float(cfg["ml"].get("contamination", 0.20))
    )
    profiles = run_ml_pipeline(
        events_df=events_df,
        contamination=effective_contamination,
        n_clusters=int(cfg["ml"].get("n_clusters", 4)),
        random_state=int(cfg["ml"].get("random_state", 42)),
    )

    if dispatch_alerts and not profiles.empty:
        notifier = SecurityNotifier(config_path=config_path)
        for record in profiles.to_dict(orient="records"):
            notifier.evaluate_ml_profile(record)

    return profiles


def run_ml_cli(
    config_path: str = "config/settings.yaml",
    contamination: float | None = None,
    alert: bool = True,
) -> None:
    """CLI entrypoint printing a formatted summary table of ML threat profiles."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    profiles = analyze_logs(
        config_path=config_path,
        contamination=contamination,
        dispatch_alerts=alert,
    )
    if profiles.empty:
        print("No honeypot telemetry available yet. Run `python main.py mock` or start the server.")
        return

    display_cols = [
        "src_ip",
        "country",
        "classification",
        "anomaly_score",
        "abuse_score",
        "auth_attempts",
        "command_count",
        "avg_pass_entropy",
        "payload_cluster_label",
    ]
    print("\nSentinelPot ML Behavioral Threat Profiles")
    print("-" * 110)
    print(profiles[display_cols].to_string(index=False))
    print("-" * 110)


if __name__ == "__main__":
    run_ml_cli()
