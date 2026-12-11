"""SentinelPot Interactive Dark-Themed Threat Analytics Dashboard (Streamlit + Plotly)."""

from __future__ import annotations

import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from src.ml_engine import load_events_dataframe, load_ml_config, run_ml_pipeline

st.set_page_config(
    page_title="SentinelPot — SSH Honeypot Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

DARK_THEME_CSS = """
<style>
  .stApp {
      background-color: #0b111c;
      color: #f8fafc;
  }
  [data-testid="stSidebar"] {
      background-color: #111827;
      border-right: 1px solid #1f2937;
  }
  [data-testid="stMetric"] {
      background-color: #111827;
      border: 1px solid #1f2937;
      border-radius: 8px;
      padding: 14px 16px;
  }
  [data-testid="stMetricLabel"] {
      color: #94a3b8;
      font-size: 0.82rem;
  }
  [data-testid="stMetricValue"] {
      color: #f8fafc;
      font-family: 'JetBrains Mono', monospace;
  }
</style>
"""
st.markdown(DARK_THEME_CSS, unsafe_allow_html=True)


def render_dashboard() -> None:
    """Render the SentinelPot Streamlit UI."""
    cfg = load_ml_config("config/settings.yaml")
    enriched_path = Path(cfg["logging"]["enriched_events_path"])
    raw_path = Path(cfg["logging"]["raw_events_path"])

    # Sidebar Controls
    st.sidebar.title("SentinelPot Controls")
    st.sidebar.caption("SSH Honeypot · OSINT · IsolationForest ML")

    contamination = st.sidebar.slider(
        "Isolation Forest Contamination",
        min_value=0.05,
        max_value=0.50,
        value=float(cfg["ml"].get("contamination", 0.20)),
        step=0.01,
        help="Expected proportion of anomalous interactive attackers in the dataset.",
    )
    min_abuse_filter = st.sidebar.slider(
        "Minimum Abuse Score Filter",
        min_value=0,
        max_value=100,
        value=0,
        step=5,
    )
    classification_filter = st.sidebar.multiselect(
        "Classification Filter",
        options=["Anomalous Probe", "Routine Scanner"],
        default=["Anomalous Probe", "Routine Scanner"],
    )
    auto_refresh = st.sidebar.checkbox("Auto-refresh every 10s", value=False)
    if st.sidebar.button("Refresh Telemetry", use_container_width=True):
        st.rerun()

    st.title("SentinelPot Threat Intelligence Dashboard")
    st.caption(
        "Real-time SSH honeypot telemetry, MaxMind GeoIP & AbuseIPDB enrichment, "
        "and unsupervised behavioral anomaly detection."
    )

    events_df = load_events_dataframe(enriched_path, raw_fallback_path=raw_path)
    if events_df.empty:
        st.info(
            "No honeypot telemetry found in `logs/enriched_events.jsonl` or `logs/honeypot_events.jsonl`. "
            "Generate sample data using `python main.py mock` followed by `python main.py enrich --once`, "
            "or start the live SSH honeypot with `python main.py server`."
        )
        return

    profiles_df = run_ml_pipeline(
        events_df=events_df,
        contamination=contamination,
        n_clusters=int(cfg["ml"].get("n_clusters", 4)),
        random_state=int(cfg["ml"].get("random_state", 42)),
    )
    if profiles_df.empty:
        st.warning("Events were loaded, but no valid source IP sessions could be profiled.")
        return

    filtered_df = profiles_df[
        (profiles_df["abuse_score"] >= min_abuse_filter)
        & (profiles_df["classification"].isin(classification_filter))
    ].copy()

    # Top KPI Metrics Row
    total_events = int(len(events_df))
    unique_attackers = int(len(profiles_df))
    anomalous_probes = int((profiles_df["classification"] == "Anomalous Probe").sum())
    max_abuse_score = int(profiles_df["abuse_score"].max()) if not profiles_df.empty else 0

    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Total Events", f"{total_events:,}")
    kpi2.metric("Unique Attackers", f"{unique_attackers:,}")
    kpi3.metric("Anomalous Probes", f"{anomalous_probes:,}")
    kpi4.metric("Max Abuse Score", f"{max_abuse_score} / 100")

    st.divider()

    # Row 1: Global Attack Map (scatter_geo) + 2D PCA Cluster Space
    col_map, col_pca = st.columns([1.35, 1.0])

    with col_map:
        st.subheader("Global Attack Origin Map")
        geo_df = filtered_df.dropna(subset=["latitude", "longitude"]).copy()
        if geo_df.empty:
            st.info(
                "No geographic coordinates available yet. Ensure `enricher` has run "
                "or mount MaxMind `GeoLite2-City.mmdb` into `./data/`."
            )
        else:
            geo_df["marker_size"] = geo_df["event_count"].clip(lower=6, upper=42)
            fig_map = px.scatter_geo(
                geo_df,
                lat="latitude",
                lon="longitude",
                color="classification",
                size="marker_size",
                hover_name="src_ip",
                hover_data={
                    "country": True,
                    "city": True,
                    "asn_org": True,
                    "abuse_score": True,
                    "command_count": True,
                    "anomaly_score": ":.3f",
                    "marker_size": False,
                    "latitude": False,
                    "longitude": False,
                },
                color_discrete_map={
                    "Anomalous Probe": "#ef4444",
                    "Routine Scanner": "#38bdf8",
                },
                projection="natural earth",
            )
            fig_map.update_geos(
                bgcolor="#0b111c",
                landcolor="#1e293b",
                oceancolor="#0b111c",
                showocean=True,
                coastlinecolor="#334155",
                countrycolor="#334155",
                showcountries=True,
            )
            fig_map.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                font_color="#e2e8f0",
                margin={"l": 0, "r": 0, "t": 8, "b": 0},
                height=400,
                legend={"orientation": "h", "yanchor": "bottom", "y": 0.01, "x": 0.01},
            )
            st.plotly_chart(fig_map, use_container_width=True)

    with col_pca:
        st.subheader("2D PCA Behavioral Cluster Space")
        if len(filtered_df) < 1:
            st.info("No attackers match the active filters.")
        else:
            fig_pca = px.scatter(
                filtered_df,
                x="pca_x",
                y="pca_y",
                color="classification",
                symbol="payload_cluster_label",
                size=filtered_df["event_count"].clip(lower=8, upper=36),
                hover_name="src_ip",
                hover_data={
                    "country": True,
                    "auth_attempts": True,
                    "command_count": True,
                    "avg_pass_entropy": ":.2f",
                    "abuse_score": True,
                    "anomaly_score": ":.3f",
                },
                color_discrete_map={
                    "Anomalous Probe": "#ef4444",
                    "Routine Scanner": "#38bdf8",
                },
            )
            fig_pca.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#0f172a",
                font_color="#e2e8f0",
                xaxis_title="Principal Component 1",
                yaxis_title="Principal Component 2",
                xaxis={"gridcolor": "#1e293b", "zerolinecolor": "#334155"},
                yaxis={"gridcolor": "#1e293b", "zerolinecolor": "#334155"},
                margin={"l": 16, "r": 16, "t": 12, "b": 16},
                height=400,
                legend={"orientation": "h", "yanchor": "bottom", "y": -0.28, "x": 0},
            )
            st.plotly_chart(fig_pca, use_container_width=True)

    # Row 2: Isolation Forest Anomaly Score Horizontal Bar Chart
    st.subheader("Isolation Forest Anomaly Scores by Attacker IP")
    if filtered_df.empty:
        st.info("Adjust filters in the sidebar to view anomaly scores.")
    else:
        top_scores = filtered_df.sort_values("anomaly_score", ascending=True).tail(15)
        fig_bar = px.bar(
            top_scores,
            x="anomaly_score",
            y="src_ip",
            orientation="h",
            color="classification",
            text=top_scores["anomaly_score"].map(lambda val: f"{val:.3f}"),
            hover_data={
                "country": True,
                "abuse_score": True,
                "command_count": True,
                "payload_cluster_label": True,
            },
            color_discrete_map={
                "Anomalous Probe": "#ef4444",
                "Routine Scanner": "#38bdf8",
            },
        )
        fig_bar.update_layout(
            paper_bgcolor="#111827",
            plot_bgcolor="#0f172a",
            font_color="#e2e8f0",
            xaxis_title="Normalized Isolation Forest Anomaly Score (0 = Normal, 1 = Outlier)",
            yaxis_title="Source IP",
            xaxis={"gridcolor": "#1e293b", "range": [0, 1.12]},
            yaxis={"gridcolor": "#1e293b"},
            margin={"l": 16, "r": 24, "t": 12, "b": 16},
            height=380,
            legend={"orientation": "h", "yanchor": "bottom", "y": 1.02, "x": 0},
        )
        fig_bar.update_traces(textposition="outside")
        st.plotly_chart(fig_bar, use_container_width=True)

    # Row 3: Searchable, Sortable Attacker Behavioral Profile Matrix
    st.subheader("Attacker Behavioral Profile Matrix")
    search_query = st.text_input(
        "Search by IP, Country, ASN, Username, or Command Payload",
        placeholder="e.g. 185.220, Russia, wget, root...",
    ).strip().lower()

    matrix_df = filtered_df.copy()
    if search_query:
        searchable_cols = [
            "src_ip",
            "country",
            "city",
            "asn_org",
            "usernames",
            "command_corpus",
            "classification",
            "payload_cluster_label",
        ]
        mask = pd.Series(False, index=matrix_df.index)
        for col in searchable_cols:
            mask |= matrix_df[col].fillna("").astype(str).str.lower().str.contains(
                search_query, regex=False
            )
        matrix_df = matrix_df[mask]

    display_columns = [
        "src_ip",
        "classification",
        "anomaly_score",
        "abuse_score",
        "country",
        "city",
        "asn_org",
        "auth_attempts",
        "avg_pass_entropy",
        "command_count",
        "avg_cmd_len",
        "session_duration_sec",
        "payload_cluster_label",
        "usernames",
        "command_corpus",
        "last_seen",
    ]
    st.dataframe(
        matrix_df[display_columns],
        use_container_width=True,
        hide_index=True,
        column_config={
            "src_ip": st.column_config.TextColumn("Source IP"),
            "classification": st.column_config.TextColumn("Classification"),
            "anomaly_score": st.column_config.ProgressColumn(
                "Anomaly Score", min_value=0.0, max_value=1.0, format="%.3f"
            ),
            "abuse_score": st.column_config.NumberColumn("Abuse Score", format="%d / 100"),
            "avg_pass_entropy": st.column_config.NumberColumn("Pass Entropy", format="%.2f"),
            "session_duration_sec": st.column_config.NumberColumn("Duration (s)", format="%.1f"),
            "command_corpus": st.column_config.TextColumn("Captured Commands", width="large"),
        },
    )

    if auto_refresh:
        time.sleep(int(cfg.get("dashboard", {}).get("default_refresh_sec", 10)))
        st.rerun()


if __name__ == "__main__":
    render_dashboard()
