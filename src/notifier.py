"""Security alert dispatcher supporting console banners and Discord webhooks."""

from __future__ import annotations

import datetime
import logging
import os
import time
from typing import Any

import requests
import yaml
from pathlib import Path

LOGGER = logging.getLogger("sentinelpot.notifier")


def _load_alert_config(config_path: str = "config/settings.yaml") -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "high_abuse_threshold": 80,
        "alert_on_interactive_anomaly": True,
        "dedup_window_sec": 600,
        "console_banners": True,
    }
    path = Path(config_path)
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as handle:
                cfg = yaml.safe_load(handle) or {}
            if isinstance(cfg.get("alerts"), dict):
                defaults.update(cfg["alerts"])
        except (OSError, yaml.YAMLError) as exc:
            LOGGER.warning("Could not read alert settings from %s: %s", config_path, exc)
    return defaults


class SecurityNotifier:
    """Dispatches formatted console alerts and optional Discord webhook embeds."""

    def __init__(self, config_path: str = "config/settings.yaml") -> None:
        self.cfg = _load_alert_config(config_path)
        self.high_abuse_threshold = int(self.cfg.get("high_abuse_threshold", 80))
        self.alert_on_interactive = bool(self.cfg.get("alert_on_interactive_anomaly", True))
        self.dedup_window_sec = int(self.cfg.get("dedup_window_sec", 600))
        self.console_banners = bool(self.cfg.get("console_banners", True))
        self.discord_webhook_url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
        self._last_alerted: dict[str, float] = {}

    def _is_duplicate(self, dedup_key: str) -> bool:
        now = time.monotonic()
        last_sent = self._last_alerted.get(dedup_key)
        if last_sent is not None and (now - last_sent) < self.dedup_window_sec:
            return True
        self._last_alerted[dedup_key] = now
        return False

    def evaluate_event(self, event: dict[str, Any]) -> bool:
        """Inspect an enriched event and dispatch alert if thresholds are exceeded."""
        src_ip = str(event.get("src_ip", "unknown"))
        abuse_score = int(event.get("abuse_score", 0) or 0)
        event_type = str(event.get("event_type", ""))
        command = str(event.get("command", ""))

        reasons: list[str] = []
        severity = "MEDIUM"

        if abuse_score >= self.high_abuse_threshold:
            reasons.append(f"High AbuseIPDB Confidence Score ({abuse_score}/100)")
            severity = "CRITICAL"

        suspicious_tokens = ("wget", "curl", "/etc/shadow", "chmod +x", "base64", "nc ", "bash -i")
        if event_type == "shell_command" and any(tok in command.lower() for tok in suspicious_tokens):
            reasons.append(f"Suspicious Payload Command Detected: `{command[:80]}`")
            severity = "HIGH" if severity != "CRITICAL" else "CRITICAL"

        if not reasons:
            return False

        dedup_key = f"event:{src_ip}:{severity}"
        if self._is_duplicate(dedup_key):
            return False

        return self.send_alert(
            title=f"SentinelPot {severity} Threat Alert — {src_ip}",
            severity=severity,
            src_ip=src_ip,
            country=str(event.get("country", "Unknown")),
            asn_org=str(event.get("asn_org", "Unknown ASN")),
            abuse_score=abuse_score,
            summary=" | ".join(reasons),
            details={
                "Event Type": event_type,
                "Username": str(event.get("username", "N/A")),
                "Command": command or "N/A",
            },
        )

    def evaluate_ml_profile(self, profile: dict[str, Any]) -> bool:
        """Inspect an ML attacker profile and dispatch alert for anomalous interactive probes."""
        src_ip = str(profile.get("src_ip", "unknown"))
        classification = str(profile.get("classification", "Routine Scanner"))
        abuse_score = int(profile.get("abuse_score", 0) or 0)
        cmd_count = int(profile.get("command_count", 0) or 0)
        anomaly_score = float(profile.get("anomaly_score", 0.0) or 0.0)

        should_alert = (
            abuse_score >= self.high_abuse_threshold
            or (self.alert_on_interactive and classification == "Anomalous Probe" and cmd_count > 0)
        )
        if not should_alert:
            return False

        severity = "CRITICAL" if abuse_score >= self.high_abuse_threshold else "HIGH"
        dedup_key = f"ml:{src_ip}:{classification}"
        if self._is_duplicate(dedup_key):
            return False

        return self.send_alert(
            title=f"Anomalous Interactive Probe Detected — {src_ip}",
            severity=severity,
            src_ip=src_ip,
            country=str(profile.get("country", "Unknown")),
            asn_org=str(profile.get("asn_org", "Unknown ASN")),
            abuse_score=abuse_score,
            summary=(
                f"IsolationForest flagged {src_ip} as {classification} "
                f"(anomaly_score={anomaly_score:.3f}, commands={cmd_count})."
            ),
            details={
                "Auth Attempts": str(profile.get("auth_attempts", 0)),
                "Commands Executed": str(cmd_count),
                "Avg Password Entropy": f"{float(profile.get('avg_pass_entropy', 0.0)):.2f} bits",
                "Session Duration": f"{float(profile.get('session_duration_sec', 0.0)):.1f}s",
            },
        )

    def send_alert(
        self,
        title: str,
        severity: str,
        src_ip: str,
        country: str,
        asn_org: str,
        abuse_score: int,
        summary: str,
        details: dict[str, str] | None = None,
    ) -> bool:
        """Render console alert banner and optionally post a Discord webhook embed."""
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if self.console_banners:
            border = "=" * 74
            lines = [
                f"\n{border}",
                f" [SENTINELPOT ALERT | {severity}] {title}",
                f" Timestamp : {timestamp}",
                f" Source IP : {src_ip} ({country} | {asn_org})",
                f" AbuseScore: {abuse_score}/100",
                f" Summary   : {summary}",
            ]
            if details:
                for key, value in details.items():
                    lines.append(f" {key:<10}: {value}")
            lines.append(f"{border}\n")
            LOGGER.warning("\n".join(lines))

        if not self.discord_webhook_url:
            return True

        color_map = {"CRITICAL": 0xDC2626, "HIGH": 0xD97706, "MEDIUM": 0x2563EB}
        fields = [
            {"name": "Source IP", "value": f"`{src_ip}`", "inline": True},
            {"name": "Origin", "value": country, "inline": True},
            {"name": "Abuse Score", "value": f"{abuse_score}/100", "inline": True},
            {"name": "ASN Organization", "value": asn_org[:100], "inline": False},
        ]
        if details:
            for key, value in details.items():
                fields.append({"name": key, "value": str(value)[:256], "inline": True})

        payload = {
            "username": "SentinelPot Threat Alert",
            "embeds": [
                {
                    "title": title,
                    "description": summary,
                    "color": color_map.get(severity, 0x38BDF8),
                    "fields": fields,
                    "timestamp": timestamp,
                    "footer": {"text": "SentinelPot SSH Honeypot Intelligence"},
                }
            ],
        }

        try:
            response = requests.post(self.discord_webhook_url, json=payload, timeout=5)
            response.raise_for_status()
            LOGGER.info("Dispatched Discord webhook alert for %s", src_ip)
            return True
        except requests.RequestException as exc:
            LOGGER.error("Failed to dispatch Discord webhook alert: %s", exc)
            return False
