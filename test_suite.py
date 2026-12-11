"""Automated integration test suite for SentinelPot.

Verifies live Paramiko SSH connections, banner emulation, credential capture,
interactive PTY shell execution, JSONL log integrity, enrichment, and ML scoring.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import paramiko

from src.enricher import ThreatEnricher
from src.honeypot import SSHHoneypotServer, load_config
from src.ml_engine import load_events_dataframe, run_ml_pipeline


def _is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def run_integration_tests(config_path: str = "config/settings.yaml") -> bool:
    """Execute end-to-end SSH honeypot integration assertions."""
    cfg = load_config(config_path)
    host = "127.0.0.1"
    port = int(cfg["server"].get("port", 2222))
    expected_banner = str(cfg["server"].get("banner", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"))
    raw_log = Path(str(cfg["logging"]["raw_events_path"]))

    started_local_server = False
    server: SSHHoneypotServer | None = None
    server_thread: threading.Thread | None = None

    if not _is_port_open(host, port):
        print(f"[TEST] Starting ephemeral SentinelPot SSH server on {host}:{port}...")
        server = SSHHoneypotServer(config_path=config_path)
        server_thread = threading.Thread(target=server.start, daemon=True)
        server_thread.start()
        started_local_server = True
        for _ in range(30):
            if _is_port_open(host, port):
                break
            time.sleep(0.1)
        assert _is_port_open(host, port), f"Honeypot failed to bind port {port}"

    test_user = "sentinel_audit"
    test_pass = "Test#Pass!2026"
    test_commands = ["whoami", "id", "uname -a", "pwd", "ls", "cat /etc/passwd", "exit"]

    try:
        # 1. Verify raw SSH banner
        with socket.create_connection((host, port), timeout=5) as raw_sock:
            banner_bytes = raw_sock.recv(256)
            banner_str = banner_bytes.decode("utf-8", errors="replace").strip()
            assert expected_banner in banner_str, (
                f"Expected banner '{expected_banner}', received '{banner_str}'"
            )
            print(f"[PASS] Banner verified: {banner_str}")

        # 2. Authenticate and run interactive PTY commands via Paramiko SSHClient
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=host,
            port=port,
            username=test_user,
            password=test_pass,
            timeout=10,
            allow_agent=False,
            look_for_keys=False,
        )
        print("[PASS] Paramiko SSH authentication succeeded")

        channel = client.invoke_shell(term="xterm", width=100, height=30)
        time.sleep(0.3)
        transcript = ""
        if channel.recv_ready():
            transcript += channel.recv(4096).decode("utf-8", errors="replace")

        for cmd in test_commands:
            channel.send(cmd + "\n")
            time.sleep(0.25)
            while channel.recv_ready():
                transcript += channel.recv(4096).decode("utf-8", errors="replace")

        client.close()
        time.sleep(0.4)

        assert test_user in transcript, "Interactive shell did not respond to whoami"
        assert "GNU/Linux" in transcript, "Interactive shell did not respond to uname -a"
        assert "root:x:0:0" in transcript, "Virtual /etc/passwd content missing from transcript"
        print("[PASS] Interactive PTY shell responses verified")

        # 3. Verify JSONL integrity & captured events
        assert raw_log.exists(), f"Expected raw log file at {raw_log}"
        parsed_events = []
        with raw_log.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed_events.append(json.loads(stripped))
                except json.JSONDecodeError as exc:
                    raise AssertionError(f"Malformed JSON on line {line_no}: {exc}") from exc

        auth_found = any(
            ev.get("event_type") == "auth_attempt"
            and ev.get("username") == test_user
            and ev.get("password") == test_pass
            for ev in parsed_events
        )
        assert auth_found, "Captured credentials not found in honeypot_events.jsonl"
        print("[PASS] Credential capture persisted to JSONL")

        logged_cmds = {
            ev.get("command")
            for ev in parsed_events
            if ev.get("event_type") == "shell_command"
        }
        for required_cmd in ("whoami", "uname -a", "cat /etc/passwd"):
            assert required_cmd in logged_cmds, f"Command '{required_cmd}' missing from JSONL"
        print("[PASS] Interactive shell commands persisted to JSONL")

        # 4. Verify Enricher + ML Engine resilience
        enricher = ThreatEnricher(config_path=config_path)
        enricher.run(run_once=True)
        events_df = load_events_dataframe(
            cfg["logging"]["enriched_events_path"], raw_fallback_path=raw_log
        )
        profiles_df = run_ml_pipeline(events_df)
        assert not profiles_df.empty, "ML pipeline returned empty profiles DataFrame"
        assert {"anomaly_score", "pca_x", "pca_y", "classification"}.issubset(profiles_df.columns)
        print(f"[PASS] Enricher + ML pipeline verified ({len(profiles_df)} profiled attacker IPs)")

        print("\nAll SentinelPot integration tests passed successfully.")
        return True
    finally:
        if started_local_server and server is not None:
            server.stop()
            if server_thread is not None:
                server_thread.join(timeout=3)


if __name__ == "__main__":
    run_integration_tests()
