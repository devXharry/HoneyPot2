import settingsYaml from '../../config/settings.yaml?raw';
import initPy from '../../src/__init__.py?raw';
import honeypotPy from '../../src/honeypot.py?raw';
import enricherPy from '../../src/enricher.py?raw';
import mlEnginePy from '../../src/ml_engine.py?raw';
import notifierPy from '../../src/notifier.py?raw';
import dashboardPy from '../../dashboard.py?raw';
import generateMockPy from '../../generate_mock_traffic.py?raw';
import testSuitePy from '../../test_suite.py?raw';
import mainPy from '../../main.py?raw';
import dockerfileRaw from '../../Dockerfile?raw';
import dockerComposeRaw from '../../docker-compose.yml?raw';
import requirementsTxt from '../../requirements.txt?raw';
import gitignoreRaw from '../../.gitignore?raw';
import readmeMd from '../../README.md?raw';

import type { RepoFile } from './types';

export const REPO_FILES: RepoFile[] = [
  {
    path: 'config/settings.yaml',
    category: 'Core Engine',
    language: 'yaml',
    summary: 'Centralized server, SSH banner, MaxMind, ML contamination, and alert threshold settings.',
    content: settingsYaml,
  },
  {
    path: 'src/__init__.py',
    category: 'Core Engine',
    language: 'python',
    summary: 'SentinelPot core package version and module exports.',
    content: initPy,
  },
  {
    path: 'src/honeypot.py',
    category: 'Core Engine',
    language: 'python',
    summary: 'Raw TCP + Paramiko SSH server emulating OpenSSH 8.9p1 with pure-Python PTY shell and thread-safe JSONL logging.',
    content: honeypotPy,
  },
  {
    path: 'src/enricher.py',
    category: 'Core Engine',
    language: 'python',
    summary: 'Byte-offset log tailing daemon with TTL IP cache, offline MaxMind GeoLite2 City/ASN lookup, and AbuseIPDB v2 REST integration.',
    content: enricherPy,
  },
  {
    path: 'src/ml_engine.py',
    category: 'Core Engine',
    language: 'python',
    summary: 'Session aggregator, Shannon password entropy, IsolationForest anomaly detector, TF-IDF + KMeans clustering, and 2D PCA.',
    content: mlEnginePy,
  },
  {
    path: 'src/notifier.py',
    category: 'Core Engine',
    language: 'python',
    summary: 'Deduplicated security alert dispatcher supporting console banners and Discord webhook embeds.',
    content: notifierPy,
  },
  {
    path: 'dashboard.py',
    category: 'Analytics & CLI',
    language: 'python',
    summary: 'Dark-themed Streamlit + Plotly dashboard with Global Attack Map, 2D PCA cluster space, anomaly bars, and profile matrix.',
    content: dashboardPy,
  },
  {
    path: 'generate_mock_traffic.py',
    category: 'Analytics & CLI',
    language: 'python',
    summary: 'Multi-archetype synthetic SSH attack traffic generator (Tor exits, cloud scanners, botnets, human intruders).',
    content: generateMockPy,
  },
  {
    path: 'test_suite.py',
    category: 'Analytics & CLI',
    language: 'python',
    summary: 'Automated Paramiko integration test verifying SSH banner, auth capture, interactive shell, JSONL integrity, and ML scoring.',
    content: testSuitePy,
  },
  {
    path: 'main.py',
    category: 'Analytics & CLI',
    language: 'python',
    summary: 'Unified argparse CLI supporting server, enrich, ml, dashboard, mock, and test subcommands.',
    content: mainPy,
  },
  {
    path: 'Dockerfile',
    category: 'Infrastructure',
    language: 'dockerfile',
    summary: 'Hardened multi-stage python:3.11-slim image running under non-root UID 10001.',
    content: dockerfileRaw,
  },
  {
    path: 'docker-compose.yml',
    category: 'Infrastructure',
    language: 'yaml',
    summary: 'Three-container production stack with cap_drop ALL, no-new-privileges, read-only ./data, and shared ./logs.',
    content: dockerComposeRaw,
  },
  {
    path: 'requirements.txt',
    category: 'Infrastructure',
    language: 'text',
    summary: 'Pinned Python 3.11+ dependency specification.',
    content: requirementsTxt,
  },
  {
    path: '.gitignore',
    category: 'Infrastructure',
    language: 'text',
    summary: 'Ignores virtualenvs, JSONL logs, RSA host keys, MaxMind .mmdb files, and .env secrets.',
    content: gitignoreRaw,
  },
  {
    path: 'README.md',
    category: 'Documentation',
    language: 'markdown',
    summary: 'Portfolio-ready architecture overview, security posture, and quickstart documentation.',
    content: readmeMd,
  },
];

export function buildScaffoldScript(): string {
  const lines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    'mkdir -p sentinelpot/config sentinelpot/src sentinelpot/logs sentinelpot/data',
    'cd sentinelpot',
    '',
  ];

  for (const file of REPO_FILES) {
    const delimiter = 'SENTINELPOT_EOF_9941';
    lines.push(`cat <<'${delimiter}' > ${file.path}`);
    lines.push(file.content.replace(/\n$/, ''));
    lines.push(delimiter);
    lines.push('');
  }

  lines.push('echo "SentinelPot repository created in $(pwd)"');
  return lines.join('\n');
}
