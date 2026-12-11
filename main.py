"""SentinelPot Unified CLI Orchestrator.

Subcommands:
  server     Start the low-interaction SSH honeypot daemon
  enrich     Start the OSINT log-tailing enricher daemon
  ml         Run the unsupervised ML anomaly detection & clustering pipeline
  dashboard  Launch the Streamlit + Plotly analytics dashboard
  mock       Generate realistic multi-archetype synthetic attack traffic
  test       Run the automated Paramiko integration test suite
"""

from __future__ import annotations

import argparse
import subprocess
import sys

from dotenv import load_dotenv

from generate_mock_traffic import generate_mock_events
from src.enricher import run_enricher
from src.honeypot import load_config, run_honeypot
from src.ml_engine import run_ml_cli
from test_suite import run_integration_tests


def build_parser() -> argparse.ArgumentParser:
    """Build unified argparse CLI for all SentinelPot workflows."""
    parser = argparse.ArgumentParser(
        prog="sentinelpot",
        description="SentinelPot — Containerized SSH Honeypot, OSINT Enricher & ML Threat Analytics",
    )
    parser.add_argument(
        "--config",
        default="config/settings.yaml",
        help="Path to YAML settings file (default: config/settings.yaml)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("server", help="Start the SSH honeypot daemon on port 2222")

    enrich_parser = subparsers.add_parser("enrich", help="Run the OSINT log-tailing enricher")
    enrich_parser.add_argument(
        "--once",
        action="store_true",
        help="Process existing backlog once and exit instead of tailing continuously",
    )

    ml_parser = subparsers.add_parser("ml", help="Execute unsupervised ML behavioral profiling")
    ml_parser.add_argument(
        "--contamination",
        type=float,
        default=None,
        help="Override IsolationForest contamination ratio (0.01 - 0.50)",
    )
    ml_parser.add_argument(
        "--no-alert",
        action="store_true",
        help="Disable console and Discord alert dispatching",
    )

    dash_parser = subparsers.add_parser("dashboard", help="Launch the Streamlit analytics dashboard")
    dash_parser.add_argument("--host", default=None, help="Bind address (default from settings.yaml)")
    dash_parser.add_argument("--port", type=int, default=None, help="Bind port (default: 8501)")

    mock_parser = subparsers.add_parser("mock", help="Generate synthetic attack traffic")
    mock_parser.add_argument("--sessions", type=int, default=1, help="Sessions per synthetic IP")
    mock_parser.add_argument("--seed", type=int, default=42, help="Random seed")
    mock_parser.add_argument(
        "--clear",
        action="store_true",
        help="Clear existing raw log before generating synthetic traffic",
    )
    mock_parser.add_argument(
        "--enrich",
        action="store_true",
        help="Immediately run one enrichment pass after generating traffic",
    )

    subparsers.add_parser("test", help="Run automated Paramiko integration tests")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Dispatch CLI subcommands."""
    load_dotenv()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "server":
        run_honeypot(config_path=args.config)
        return 0

    if args.command == "enrich":
        run_enricher(config_path=args.config, run_once=args.once)
        return 0

    if args.command == "ml":
        run_ml_cli(
            config_path=args.config,
            contamination=args.contamination,
            alert=not args.no_alert,
        )
        return 0

    if args.command == "dashboard":
        cfg = load_config(args.config)
        dash_cfg = cfg.get("dashboard", {})
        host = args.host or str(dash_cfg.get("host", "0.0.0.0"))
        port = args.port or int(dash_cfg.get("port", 8501))
        cmd = [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            "dashboard.py",
            "--server.address",
            host,
            "--server.port",
            str(port),
            "--server.headless",
            "true",
            "--theme.base",
            "dark",
        ]
        return subprocess.call(cmd)

    if args.command == "mock":
        generate_mock_events(
            config_path=args.config,
            sessions_per_ip=args.sessions,
            seed=args.seed,
            clear_existing=args.clear,
        )
        if args.enrich:
            run_enricher(config_path=args.config, run_once=True)
        return 0

    if args.command == "test":
        ok = run_integration_tests(config_path=args.config)
        return 0 if ok else 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
