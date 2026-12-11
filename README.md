# SentinelPot — Containerized SSH Honeypot, OSINT Enrichment & ML Threat Analytics

**SentinelPot** is a production-grade, low-interaction SSH honeypot designed to capture unauthorized authentication attempts and interactive shell sessions, enrich attacker IPs with real-time OSINT intelligence (MaxMind GeoLite2 + AbuseIPDB v2), detect anomalous behavioral patterns using unsupervised machine learning (`IsolationForest`, `TF-IDF + KMeans`, `PCA`), and visualize live threat intelligence through a dark-themed Streamlit + Plotly dashboard.

---

## Architecture

```text
                        ┌───────────────────────────────────────┐
   Internet / Scanners  │        sentinelpot_core (:2222)       │
   ───────────────────► │  Raw TCP Socket + Paramiko SSH Server │
                        │  Banner: OpenSSH_8.9p1 Ubuntu-3ubuntu │
                        │  Emulated POSIX PTY (Zero Host Exec)  │
                        └───────────────────┬───────────────────┘
                                            │ appends JSONL
                                            ▼
                               logs/honeypot_events.jsonl
                                            │
                                            │ tail -f (byte-offset + TTL cache)
                                            ▼
                        ┌───────────────────────────────────────┐
                        │        sentinelpot_enricher           │
                        │  • Offline MaxMind City & ASN (.mmdb) │
                        │  • AbuseIPDB v2 REST API              │
                        │  • SecurityNotifier (Console/Discord) │
                        └───────────────────┬───────────────────┘
                                            │ appends JSONL
                                            ▼
                               logs/enriched_events.jsonl
                                            │
                        ┌───────────────────┴───────────────────┐
                        ▼                                       ▼
        ┌──────────────────────────────┐       ┌─────────────────────────────────┐
        │     src/ml_engine.py         │       │  sentinelpot_dashboard (:8501)  │
        │  • Session Aggregation       │──────►│  • Global Attack Map (Geo)      │
        │  • Shannon Password Entropy  │       │  • 2D PCA Behavioral Clusters   │
        │  • IsolationForest Outliers  │       │  • IsolationForest Score Chart  │
        │  • TF-IDF + KMeans Payloads  │       │  • Interactive Profile Matrix   │
        └──────────────────────────────┘       └─────────────────────────────────┘
```

---

## Key Capabilities

- **Low-Interaction SSH Emulation (`src/honeypot.py`)**: Advertises `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`, auto-generates an RSA-2048 host key on first boot, logs all password/publickey auth attempts, and emulates an interactive PTY (`ls`, `pwd`, `cd`, `whoami`, `id`, `uname -a`, `cat`, `wget`, `curl`, `exit`) purely in Python without ever executing attacker input on the host OS.
- **Continuous OSINT Enrichment (`src/enricher.py`)**: Byte-offset log tailer with rotation detection, in-memory TTL IP caching, offline MaxMind GeoLite2 City/ASN enrichment (gracefully resilient if `.mmdb` databases are absent), and optional AbuseIPDB v2 reputation lookup.
- **Unsupervised ML Profiling (`src/ml_engine.py`)**: Computes behavioral features (`session_duration_sec`, `auth_attempts`, Shannon `avg_pass_entropy`, `command_count`, `avg_cmd_len`, `abuse_score`), scores outliers via `IsolationForest`, clusters command payloads via `TfidfVectorizer` + `KMeans`, and projects attackers into 2D `PCA` space.
- **Real-Time Threat Alerts (`src/notifier.py`)**: Emits structured console alert banners and optional Discord webhook embeds for high-abuse IPs (`>= 80`) or anomalous interactive sessions.
- **Hardened Container Stack (`Dockerfile`, `docker-compose.yml`)**: Multi-stage `python:3.11-slim` runtime under non-root `UID 10001`, `cap_drop: [ALL]`, `no-new-privileges:true`, and read-only `./data` mounts.

---

## Configuration & Environment Variables

Create a `.env` file in the repository root (optional — SentinelPot runs cleanly without external keys):

```bash
ABUSEIPDB_API_KEY="your_abuseipdb_v2_api_key"
DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
```

Optional offline GeoIP databases can be placed in `./data/`:
- `data/GeoLite2-City.mmdb`
- `data/GeoLite2-ASN.mmdb`

---

## Quickstart (Docker Compose)

```bash
mkdir -p logs data
docker compose up -d --build
docker compose exec sentinelpot_core python main.py mock
docker compose exec sentinelpot_core python main.py test
docker compose exec sentinelpot_core python main.py ml
```

Open the interactive threat dashboard at **`http://localhost:8501`**, or connect directly to the SSH honeypot:

```bash
ssh -p 2222 root@localhost
```

---

## Local CLI Reference

| Command | Description |
| :--- | :--- |
| `python main.py server` | Start the SSH honeypot listener on port `2222` |
| `python main.py enrich` | Start the continuous OSINT log-tailing daemon |
| `python main.py enrich --once` | Enrich current raw event backlog and exit |
| `python main.py ml` | Compute ML behavioral profiles and print summary table |
| `python main.py dashboard` | Launch the dark-themed Streamlit dashboard on port `8501` |
| `python main.py mock --enrich` | Generate multi-archetype synthetic traffic and enrich immediately |
| `python main.py test` | Run automated Paramiko SSH + JSONL integration verification |
