"""Continuous OSINT threat enrichment daemon for SentinelPot.

Tails logs/honeypot_events.jsonl with byte-offset tracking and in-memory IP
caching, enriches public IPs using offline MaxMind GeoLite2 City/ASN databases
and the AbuseIPDB v2 REST API, and appends enriched JSONL records to
logs/enriched_events.jsonl.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import signal
import time
from pathlib import Path
from typing import Any

import requests
import yaml
from dotenv import load_dotenv

from src.notifier import SecurityNotifier

try:
    import geoip2.database
    import geoip2.errors
except ImportError:  # pragma: no cover - optional runtime guard
    geoip2 = None  # type: ignore[assignment]

LOGGER = logging.getLogger("sentinelpot.enricher")

# Deterministic offline fallback coordinates for well-known public prefixes used
# when MaxMind .mmdb files have not yet been mounted into ./data/.
FALLBACK_PREFIX_GEO: dict[str, dict[str, Any]] = {
    "185.220.": {
        "country": "Germany",
        "country_iso": "DE",
        "city": "Frankfurt",
        "latitude": 50.1109,
        "longitude": 8.6821,
        "asn": 205100,
        "asn_org": "F3 Netze e.V. (Tor Exit)",
        "fallback_abuse_score": 96,
    },
    "45.155.": {
        "country": "Russia",
        "country_iso": "RU",
        "city": "Moscow",
        "latitude": 55.7558,
        "longitude": 37.6173,
        "asn": 49505,
        "asn_org": "Selectel Ltd",
        "fallback_abuse_score": 92,
    },
    "194.26.": {
        "country": "Netherlands",
        "country_iso": "NL",
        "city": "Amsterdam",
        "latitude": 52.3676,
        "longitude": 4.9041,
        "asn": 209605,
        "asn_org": "HostGlobal Plus",
        "fallback_abuse_score": 88,
    },
    "167.94.": {
        "country": "United States",
        "country_iso": "US",
        "city": "Ann Arbor",
        "latitude": 42.2808,
        "longitude": -83.7430,
        "asn": 398722,
        "asn_org": "Censys, Inc.",
        "fallback_abuse_score": 28,
    },
    "104.248.": {
        "country": "United States",
        "country_iso": "US",
        "city": "New York",
        "latitude": 40.7128,
        "longitude": -74.0060,
        "asn": 14061,
        "asn_org": "DigitalOcean, LLC",
        "fallback_abuse_score": 64,
    },
    "118.25.": {
        "country": "China",
        "country_iso": "CN",
        "city": "Shanghai",
        "latitude": 31.2304,
        "longitude": 121.4737,
        "asn": 45090,
        "asn_org": "Tencent Cloud Computing",
        "fallback_abuse_score": 78,
    },
    "177.54.": {
        "country": "Brazil",
        "country_iso": "BR",
        "city": "Sao Paulo",
        "latitude": -23.5505,
        "longitude": -46.6333,
        "asn": 262997,
        "asn_org": "Claro S.A.",
        "fallback_abuse_score": 71,
    },
    "103.145.": {
        "country": "Singapore",
        "country_iso": "SG",
        "city": "Singapore",
        "latitude": 1.3521,
        "longitude": 103.8198,
        "asn": 138915,
        "asn_org": "APNIC Cloud Transit",
        "fallback_abuse_score": 55,
    },
    "91.240.": {
        "country": "Romania",
        "country_iso": "RO",
        "city": "Bucharest",
        "latitude": 44.4268,
        "longitude": 26.1025,
        "asn": 9009,
        "asn_org": "M247 Europe SRL",
        "fallback_abuse_score": 85,
    },
    "41.216.": {
        "country": "South Africa",
        "country_iso": "ZA",
        "city": "Johannesburg",
        "latitude": -26.2041,
        "longitude": 28.0473,
        "asn": 328112,
        "asn_org": "Afrihost Cloud",
        "fallback_abuse_score": 62,
    },
    "13.234.": {
        "country": "India",
        "country_iso": "IN",
        "city": "Mumbai",
        "latitude": 19.0760,
        "longitude": 72.8777,
        "asn": 16509,
        "asn_org": "Amazon AWS Asia Pacific",
        "fallback_abuse_score": 41,
    },
    "211.234.": {
        "country": "South Korea",
        "country_iso": "KR",
        "city": "Seoul",
        "latitude": 37.5665,
        "longitude": 126.9780,
        "asn": 4766,
        "asn_org": "Korea Telecom",
        "fallback_abuse_score": 74,
    },
}


def load_enrichment_config(config_path: str = "config/settings.yaml") -> dict[str, Any]:
    """Load YAML configuration with safe defaults."""
    defaults: dict[str, Any] = {
        "logging": {
            "raw_events_path": "logs/honeypot_events.jsonl",
            "enriched_events_path": "logs/enriched_events.jsonl",
        },
        "enrichment": {
            "poll_interval_sec": 1.0,
            "cache_ttl_sec": 3600,
            "maxmind_city_db": "data/GeoLite2-City.mmdb",
            "maxmind_asn_db": "data/GeoLite2-ASN.mmdb",
            "abuseipdb_url": "https://api.abuseipdb.com/api/v2/check",
            "abuseipdb_max_age_days": 90,
            "abuseipdb_timeout_sec": 5,
            "fallback_geo_on_missing_mmdb": True,
        },
    }
    path = Path(config_path)
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as handle:
                loaded = yaml.safe_load(handle) or {}
            for section in ("logging", "enrichment"):
                if isinstance(loaded.get(section), dict):
                    defaults[section].update(loaded[section])
        except (OSError, yaml.YAMLError) as exc:
            LOGGER.warning("Failed to load %s; using defaults: %s", config_path, exc)
    return defaults


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid globally routable IP address."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return False


class ThreatEnricher:
    """Tails raw honeypot JSONL logs and enriches records with GeoIP, ASN, and AbuseIPDB."""

    def __init__(self, config_path: str = "config/settings.yaml") -> None:
        load_dotenv()
        self.config_path = config_path
        self.config = load_enrichment_config(config_path)
        log_cfg = self.config["logging"]
        enr_cfg = self.config["enrichment"]

        self.raw_path = Path(str(log_cfg["raw_events_path"]))
        self.enriched_path = Path(str(log_cfg["enriched_events_path"]))
        self.poll_interval = float(enr_cfg.get("poll_interval_sec", 1.0))
        self.cache_ttl = float(enr_cfg.get("cache_ttl_sec", 3600))
        self.abuseipdb_url = str(
            enr_cfg.get("abuseipdb_url", "https://api.abuseipdb.com/api/v2/check")
        )
        self.abuseipdb_max_age = int(enr_cfg.get("abuseipdb_max_age_days", 90))
        self.abuseipdb_timeout = float(enr_cfg.get("abuseipdb_timeout_sec", 5))
        self.fallback_geo = bool(enr_cfg.get("fallback_geo_on_missing_mmdb", True))
        self.abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

        self._ip_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._stop_requested = False
        self._file_offset = 0

        self.raw_path.parent.mkdir(parents=True, exist_ok=True)
        self.enriched_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.raw_path.exists():
            self.raw_path.touch()
        if not self.enriched_path.exists():
            self.enriched_path.touch()

        self.city_reader = self._open_mmdb(str(enr_cfg.get("maxmind_city_db", "")), "City")
        self.asn_reader = self._open_mmdb(str(enr_cfg.get("maxmind_asn_db", "")), "ASN")
        self.notifier = SecurityNotifier(config_path=config_path)

        if not self.abuseipdb_api_key:
            LOGGER.info(
                "ABUSEIPDB_API_KEY not set; live AbuseIPDB lookups skipped (graceful fallback enabled)."
            )

    def _open_mmdb(self, db_path: str, label: str) -> Any | None:
        if geoip2 is None:
            LOGGER.warning("geoip2 package unavailable; skipping %s database.", label)
            return None
        path = Path(db_path)
        if not db_path or not path.exists():
            LOGGER.warning(
                "MaxMind %s database not found at %s; continuing with graceful fallback.",
                label,
                db_path,
            )
            return None
        try:
            reader = geoip2.database.Reader(str(path))
            LOGGER.info("Loaded MaxMind %s database from %s", label, path)
            return reader
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("Failed to open MaxMind %s database (%s): %s", label, path, exc)
            return None

    def close(self) -> None:
        """Close open MaxMind reader file handles."""
        for reader in (self.city_reader, self.asn_reader):
            if reader is not None:
                try:
                    reader.close()
                except Exception:  # noqa: BLE001
                    pass

    def stop(self) -> None:
        """Request graceful daemon loop termination."""
        self._stop_requested = True

    def enrich_ip(self, ip_str: str) -> dict[str, Any]:
        """Lookup GeoIP, ASN, and AbuseIPDB metadata with in-memory TTL caching."""
        now = time.monotonic()
        cached = self._ip_cache.get(ip_str)
        if cached is not None and (now - cached[0]) < self.cache_ttl:
            return dict(cached[1])

        meta: dict[str, Any] = {
            "is_public_ip": False,
            "country": "Local/Private",
            "country_iso": "LO",
            "city": "Local Network",
            "latitude": None,
            "longitude": None,
            "asn": None,
            "asn_org": "Private Network",
            "abuse_score": 0,
            "abuse_reports": 0,
            "usage_type": "Private",
            "enrichment_source": "local",
        }

        if not is_public_ip(ip_str):
            self._ip_cache[ip_str] = (now, meta)
            return dict(meta)

        meta.update(
            {
                "is_public_ip": True,
                "country": "Unknown",
                "country_iso": "XX",
                "city": "Unknown",
                "asn_org": "Unknown ASN",
                "usage_type": "Unknown",
                "enrichment_source": "partial",
            }
        )

        # 1. Offline MaxMind GeoLite2 City lookup
        geo_resolved = False
        if self.city_reader is not None:
            try:
                city_resp = self.city_reader.city(ip_str)
                meta["country"] = city_resp.country.name or "Unknown"
                meta["country_iso"] = city_resp.country.iso_code or "XX"
                meta["city"] = city_resp.city.name or "Unknown"
                meta["latitude"] = city_resp.location.latitude
                meta["longitude"] = city_resp.location.longitude
                geo_resolved = True
            except Exception:  # noqa: BLE001
                pass

        # 2. Offline MaxMind GeoLite2 ASN lookup
        if self.asn_reader is not None:
            try:
                asn_resp = self.asn_reader.asn(ip_str)
                meta["asn"] = asn_resp.autonomous_system_number
                meta["asn_org"] = asn_resp.autonomous_system_organization or "Unknown ASN"
            except Exception:  # noqa: BLE001
                pass

        # Optional deterministic fallback when MaxMind .mmdb files are absent
        fallback_abuse = 0
        if not geo_resolved and self.fallback_geo:
            for prefix, info in FALLBACK_PREFIX_GEO.items():
                if ip_str.startswith(prefix):
                    meta["country"] = info["country"]
                    meta["country_iso"] = info["country_iso"]
                    meta["city"] = info["city"]
                    meta["latitude"] = info["latitude"]
                    meta["longitude"] = info["longitude"]
                    meta["asn"] = info["asn"]
                    meta["asn_org"] = info["asn_org"]
                    meta["enrichment_source"] = "fallback_offline"
                    fallback_abuse = int(info["fallback_abuse_score"])
                    break

        # 3. AbuseIPDB v2 REST API lookup
        if self.abuseipdb_api_key:
            abuse_data = self._query_abuseipdb(ip_str)
            if abuse_data is not None:
                meta["abuse_score"] = int(abuse_data.get("abuseConfidenceScore", 0) or 0)
                meta["abuse_reports"] = int(abuse_data.get("totalReports", 0) or 0)
                meta["usage_type"] = str(abuse_data.get("usageType") or "Unknown")
                if meta["country"] == "Unknown" and abuse_data.get("countryCode"):
                    meta["country_iso"] = str(abuse_data["countryCode"])
                meta["enrichment_source"] = (
                    "maxmind+abuseipdb" if geo_resolved else "abuseipdb"
                )
        elif fallback_abuse > 0:
            meta["abuse_score"] = fallback_abuse
            meta["abuse_reports"] = max(1, fallback_abuse // 4)
        elif geo_resolved:
            meta["enrichment_source"] = "maxmind"

        self._ip_cache[ip_str] = (now, meta)
        return dict(meta)

    def _query_abuseipdb(self, ip_str: str) -> dict[str, Any] | None:
        headers = {
            "Key": self.abuseipdb_api_key,
            "Accept": "application/json",
        }
        params = {
            "ipAddress": ip_str,
            "maxAgeInDays": str(self.abuseipdb_max_age),
        }
        try:
            response = requests.get(
                self.abuseipdb_url,
                headers=headers,
                params=params,
                timeout=self.abuseipdb_timeout,
            )
            if response.status_code == 429:
                LOGGER.warning("AbuseIPDB rate limit reached (429) for %s", ip_str)
                return None
            response.raise_for_status()
            body = response.json()
            data = body.get("data")
            return data if isinstance(data, dict) else None
        except (requests.RequestException, ValueError) as exc:
            LOGGER.warning("AbuseIPDB lookup failed for %s: %s", ip_str, exc)
            return None

    def process_new_lines(self) -> int:
        """Read newly appended JSONL lines since last byte offset and enrich them."""
        if not self.raw_path.exists():
            return 0

        file_size = self.raw_path.stat().st_size
        if file_size < self._file_offset:
            LOGGER.info("Detected log rotation/truncation on %s; resetting offset.", self.raw_path)
            self._file_offset = 0

        processed = 0
        with self.raw_path.open("r", encoding="utf-8") as reader:
            reader.seek(self._file_offset)
            with self.enriched_path.open("a", encoding="utf-8") as writer:
                while True:
                    line = reader.readline()
                    if not line:
                        break
                    self._file_offset = reader.tell()
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        raw_event = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        LOGGER.warning("Skipping malformed JSONL line: %s", exc)
                        continue

                    src_ip = str(raw_event.get("src_ip", ""))
                    enriched = dict(raw_event)
                    enriched.update(self.enrich_ip(src_ip))

                    writer.write(json.dumps(enriched, ensure_ascii=False) + "\n")
                    writer.flush()
                    self.notifier.evaluate_event(enriched)
                    processed += 1

        return processed

    def run(self, run_once: bool = False) -> int:
        """Continuously tail raw events or run a single catch-up pass."""
        LOGGER.info(
            "SentinelPot Enricher watching %s -> %s (once=%s)",
            self.raw_path,
            self.enriched_path,
            run_once,
        )
        total_processed = 0
        try:
            while not self._stop_requested:
                count = self.process_new_lines()
                total_processed += count
                if count > 0:
                    LOGGER.info("Enriched %d new event(s).", count)
                if run_once:
                    break
                time.sleep(self.poll_interval)
        finally:
            self.close()
        return total_processed


def run_enricher(config_path: str = "config/settings.yaml", run_once: bool = False) -> int:
    """CLI entrypoint for the enrichment daemon."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    enricher = ThreatEnricher(config_path=config_path)

    def _handle_signal(signum: int, _frame: Any) -> None:
        LOGGER.info("Received signal %d; stopping enricher.", signum)
        enricher.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    return enricher.run(run_once=run_once)


if __name__ == "__main__":
    run_enricher()
