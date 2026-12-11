import { useMemo, useState } from 'react';
import {
  Activity,
  ArrowDownUp,
  BellRing,
  Code2,
  Database,
  Search,
  ShieldAlert,
  Terminal,
  Trash2,
} from 'lucide-react';
import type { AttackerProfile, HoneypotEvent } from './web/types';
import {
  deriveSecurityAlerts,
  generateSyntheticEvents,
  runClientMlPipeline,
} from './web/mlEngine';
import { GlobalAttackMap } from './web/components/GlobalAttackMap';
import { PcaScatterChart } from './web/components/PcaScatterChart';
import { AnomalyBarChart } from './web/components/AnomalyBarChart';
import { SshTerminalView } from './web/components/SshTerminalView';
import { CodebaseView } from './web/components/CodebaseView';

type ActiveView = 'analytics' | 'honeypot' | 'alerts' | 'codebase';
type SortKey =
  | 'anomaly_score'
  | 'abuse_score'
  | 'auth_attempts'
  | 'command_count'
  | 'avg_pass_entropy'
  | 'session_duration_sec';

const NAV_ITEMS: { id: ActiveView; label: string; icon: typeof Activity }[] = [
  { id: 'analytics', label: 'Threat Analytics', icon: Activity },
  { id: 'honeypot', label: 'Live SSH Honeypot', icon: Terminal },
  { id: 'alerts', label: 'Security Alerts', icon: BellRing },
  { id: 'codebase', label: 'Codebase Explorer', icon: Code2 },
];

export default function App() {
  const [activeView, setActiveView] = useState<ActiveView>('analytics');
  const [seed, setSeed] = useState(42);
  const [events, setEvents] = useState<HoneypotEvent[]>(() => generateSyntheticEvents(42));
  const [contamination, setContamination] = useState(0.25);
  const [abuseThreshold, setAbuseThreshold] = useState(80);
  const [searchQuery, setSearchQuery] = useState('');
  const [classFilter, setClassFilter] = useState<'all' | 'Anomalous Probe' | 'Routine Scanner'>(
    'all'
  );
  const [sortKey, setSortKey] = useState<SortKey>('anomaly_score');
  const [sortAsc, setSortAsc] = useState(false);
  const [selectedIp, setSelectedIp] = useState<string | null>(null);

  const profiles = useMemo(
    () => runClientMlPipeline(events, contamination),
    [events, contamination]
  );

  const alerts = useMemo(
    () => deriveSecurityAlerts(profiles, abuseThreshold),
    [profiles, abuseThreshold]
  );

  const filteredProfiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return profiles
      .filter((p) => {
        if (classFilter !== 'all' && p.classification !== classFilter) return false;
        if (!q) return true;
        return (
          p.src_ip.toLowerCase().includes(q) ||
          p.country.toLowerCase().includes(q) ||
          p.city.toLowerCase().includes(q) ||
          p.asn_org.toLowerCase().includes(q) ||
          p.payload_cluster_label.toLowerCase().includes(q) ||
          p.usernames.some((u) => u.toLowerCase().includes(q)) ||
          p.commands.some((c) => c.toLowerCase().includes(q))
        );
      })
      .sort((a, b) => {
        const delta = a[sortKey] - b[sortKey];
        return sortAsc ? delta : -delta;
      });
  }, [profiles, searchQuery, classFilter, sortKey, sortAsc]);

  const selectedProfile: AttackerProfile | null = useMemo(
    () => profiles.find((p) => p.src_ip === selectedIp) ?? null,
    [profiles, selectedIp]
  );

  const totalEvents = events.length;
  const uniqueAttackers = profiles.length;
  const anomalousProbes = profiles.filter((p) => p.is_anomaly).length;
  const maxAbuseScore = profiles.length
    ? Math.max(...profiles.map((p) => p.abuse_score))
    : 0;

  const handleSort = (key: SortKey) => {
    if (sortKey === key) setSortAsc((prev) => !prev);
    else {
      setSortKey(key);
      setSortAsc(false);
    }
  };

  const handleGenerateMock = () => {
    const nextSeed = seed + 17;
    setSeed(nextSeed);
    setEvents((prev) => [...prev, ...generateSyntheticEvents(nextSeed)]);
  };

  const handleResetTelemetry = () => {
    setEvents([]);
    setSelectedIp(null);
  };

  const handleCaptureEvent = (event: HoneypotEvent) => {
    setEvents((prev) => [...prev, event]);
  };

  const activeNavLabel =
    NAV_ITEMS.find((item) => item.id === activeView)?.label ?? 'Threat Analytics';

  return (
    <div className="min-h-screen bg-[#0B111C] text-slate-100 flex">
      {/* Left Sidebar (256px) */}
      <aside className="w-64 shrink-0 bg-[#111827] border-r border-slate-800 flex flex-col justify-between sticky top-0 h-screen overflow-y-auto">
        <div className="p-5 space-y-7">
          <div>
            <div className="text-base font-bold tracking-tight text-slate-50 font-display whitespace-nowrap">
              SentinelPot
            </div>
            <p className="text-xs text-slate-400 mt-1">
              SSH Honeypot &amp; OSINT ML Stack
            </p>
          </div>

          <nav className="space-y-1" aria-label="Primary Workspace Navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveView(item.id)}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    isActive
                      ? 'bg-slate-800 text-sky-300'
                      : 'text-slate-300 hover:bg-slate-800/50 hover:text-slate-100'
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </span>
                  {item.id === 'alerts' && alerts.length > 0 && (
                    <span className="font-mono tabular-nums text-[11px] text-red-400">
                      {alerts.length}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* ML & Alert Controls */}
          <div className="pt-5 border-t border-slate-800 space-y-5">
            <div>
              <div className="flex items-center justify-between text-xs mb-2">
                <label htmlFor="contamination-slider" className="text-slate-300 font-medium">
                  Contamination Rate
                </label>
                <span className="font-mono tabular-nums text-sky-400">
                  {contamination.toFixed(2)}
                </span>
              </div>
              <input
                id="contamination-slider"
                type="range"
                min={0.05}
                max={0.5}
                step={0.01}
                value={contamination}
                onChange={(e) => setContamination(parseFloat(e.target.value))}
                className="w-full accent-sky-400 cursor-pointer"
              />
              <div className="flex justify-between text-[11px] font-mono text-slate-500 mt-1">
                <span>0.05</span>
                <span>0.25</span>
                <span>0.50</span>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs mb-2">
                <label htmlFor="abuse-slider" className="text-slate-300 font-medium">
                  Alert Abuse Threshold
                </label>
                <span className="font-mono tabular-nums text-amber-400">
                  {abuseThreshold}
                </span>
              </div>
              <input
                id="abuse-slider"
                type="range"
                min={50}
                max={95}
                step={5}
                value={abuseThreshold}
                onChange={(e) => setAbuseThreshold(parseInt(e.target.value, 10))}
                className="w-full accent-amber-400 cursor-pointer"
              />
              <div className="flex justify-between text-[11px] font-mono text-slate-500 mt-1">
                <span>50</span>
                <span>80</span>
                <span>95</span>
              </div>
            </div>
          </div>
        </div>

        {/* Sidebar Footer Actions */}
        <div className="p-5 border-t border-slate-800 space-y-3">
          <button
            type="button"
            onClick={handleResetTelemetry}
            className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-300 bg-[#0B111C] border border-slate-800 rounded-md hover:border-slate-700 hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear Telemetry
          </button>
          <p className="text-[11px] text-slate-500 leading-relaxed">
            Port 2222 SSH · MaxMind GeoLite2 · AbuseIPDB v2 · IsolationForest
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb Left, Single Primary Action Right */}
        <header className="h-14 px-8 border-b border-slate-800 bg-[#0B111C]/95 backdrop-blur sticky top-0 z-20 flex items-center justify-between gap-8">
          <div className="flex items-center gap-2 text-xs text-slate-400 whitespace-nowrap shrink-0">
            <span className="text-slate-500">SentinelPot</span>
            <span aria-hidden="true">/</span>
            <span className="text-slate-100 font-medium">{activeNavLabel}</span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={handleGenerateMock}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-sky-500 text-slate-950 rounded-md hover:bg-sky-400 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Database className="w-3.5 h-3.5" />
              Generate Mock Traffic
            </button>
          </div>
        </header>

        <main className="flex-1 p-8 max-w-[1440px] w-full mx-auto space-y-6">
          {activeView === 'analytics' && (
            <>
              {/* KPI Metrics Strip */}
              <section
                aria-label="Key Threat Metrics"
                className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4"
              >
                <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
                  <div className="text-xs text-slate-400">Total Events</div>
                  <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-50">
                    {totalEvents.toLocaleString()}
                  </div>
                  <div className="mt-1 text-xs text-slate-500">
                    Auth attempts &amp; shell commands
                  </div>
                </div>

                <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
                  <div className="text-xs text-slate-400">Unique Attackers</div>
                  <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-50">
                    {uniqueAttackers.toLocaleString()}
                  </div>
                  <div className="mt-1 text-xs text-slate-500">
                    Distinct public source IPs
                  </div>
                </div>

                <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
                  <div className="text-xs text-slate-400">Anomalous Probes</div>
                  <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-red-400">
                    {anomalousProbes.toLocaleString()}
                  </div>
                  <div className="mt-1 text-xs text-slate-500">
                    IsolationForest outliers at {(contamination * 100).toFixed(0)}%
                  </div>
                </div>

                <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
                  <div className="text-xs text-slate-400">Max Abuse Score</div>
                  <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-amber-400">
                    {maxAbuseScore}
                    <span className="text-sm text-slate-500 font-normal"> / 100</span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500">
                    Peak AbuseIPDB confidence
                  </div>
                </div>
              </section>

              {events.length === 0 ? (
                <div className="bg-[#111827] border border-slate-800 rounded-lg p-12 text-center space-y-4">
                  <h2 className="text-base font-semibold text-slate-100">
                    No Honeypot Telemetry Recorded
                  </h2>
                  <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
                    Generate multi-archetype synthetic attack traffic or open the Live SSH
                    Honeypot terminal to capture credentials and shell commands in real time.
                  </p>
                  <div className="flex items-center justify-center gap-3 pt-1">
                    <button
                      type="button"
                      onClick={handleGenerateMock}
                      className="px-4 py-2 text-xs font-medium bg-sky-500 text-slate-950 rounded-md hover:bg-sky-400 transition-colors cursor-pointer"
                    >
                      Generate Synthetic Traffic
                    </button>
                    <button
                      type="button"
                      onClick={() => setActiveView('honeypot')}
                      className="px-4 py-2 text-xs font-medium bg-slate-800 text-slate-100 border border-slate-700 rounded-md hover:bg-slate-700 transition-colors cursor-pointer"
                    >
                      Open Live SSH Terminal
                    </button>
                  </div>
                </div>
              ) : (
                <>
                  {/* Global Map + 2D PCA Cluster Space */}
                  <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
                    <div className="xl:col-span-7 flex flex-col">
                      <GlobalAttackMap
                        profiles={filteredProfiles}
                        selectedIp={selectedIp}
                        onSelectIp={(ip) =>
                          setSelectedIp((prev) => (prev === ip ? null : ip))
                        }
                      />
                    </div>
                    <div className="xl:col-span-5 flex flex-col">
                      <PcaScatterChart
                        profiles={filteredProfiles}
                        selectedIp={selectedIp}
                        onSelectIp={(ip) =>
                          setSelectedIp((prev) => (prev === ip ? null : ip))
                        }
                      />
                    </div>
                  </section>

                  {/* Isolation Forest Anomaly Bar Chart */}
                  <AnomalyBarChart
                    profiles={filteredProfiles}
                    contamination={contamination}
                    selectedIp={selectedIp}
                    onSelectIp={(ip) =>
                      setSelectedIp((prev) => (prev === ip ? null : ip))
                    }
                  />

                  {/* Selected Session Detail Drawer (Inline Single-Elevation) */}
                  {selectedProfile && (
                    <section className="bg-[#111827] border border-slate-700 rounded-lg p-5">
                      <div className="flex flex-wrap items-center justify-between gap-4 pb-3 border-b border-slate-800">
                        <div>
                          <div className="flex items-center gap-3">
                            <h3 className="text-sm font-mono font-semibold text-slate-100">
                              {selectedProfile.src_ip}
                            </h3>
                            <span
                              className={`text-xs font-medium ${
                                selectedProfile.is_anomaly
                                  ? 'text-red-400'
                                  : 'text-sky-400'
                              }`}
                            >
                              {selectedProfile.classification}
                            </span>
                          </div>
                          <p className="text-xs text-slate-400 mt-1">
                            {selectedProfile.city}, {selectedProfile.country} ·{' '}
                            {selectedProfile.asn_org} · {selectedProfile.payload_cluster_label}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => setSelectedIp(null)}
                          className="text-xs text-slate-400 hover:text-slate-100 cursor-pointer"
                        >
                          Close Details
                        </button>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 text-xs">
                        <div>
                          <div className="text-slate-400 mb-2">
                            Attempted Usernames &amp; Behavioral Metrics
                          </div>
                          <div className="font-mono text-slate-200 space-y-1.5">
                            <div>
                              Usernames:{' '}
                              <span className="text-amber-300">
                                {selectedProfile.usernames.join(', ') || 'None'}
                              </span>
                            </div>
                            <div className="tabular-nums">
                              Auth Attempts: {selectedProfile.auth_attempts} · Avg Password
                              Entropy: {selectedProfile.avg_pass_entropy.toFixed(2)} bits
                            </div>
                            <div className="tabular-nums">
                              Session Duration: {selectedProfile.session_duration_sec.toFixed(1)}s ·
                              Avg Command Length: {selectedProfile.avg_cmd_len.toFixed(1)} chars
                            </div>
                          </div>
                        </div>

                        <div>
                          <div className="text-slate-400 mb-2">
                            Captured Interactive Shell Commands ({selectedProfile.commands.length})
                          </div>
                          {selectedProfile.commands.length === 0 ? (
                            <div className="text-slate-500 font-mono">
                              No interactive shell commands recorded (credential scan only).
                            </div>
                          ) : (
                            <pre className="bg-[#080D16] border border-slate-800 rounded p-3 font-mono text-[11px] text-emerald-300 overflow-x-auto leading-relaxed">
                              {selectedProfile.commands.join('\n')}
                            </pre>
                          )}
                        </div>
                      </div>
                    </section>
                  )}

                  {/* Searchable, Sortable Attacker Behavioral Profile Matrix */}
                  <section className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
                    <div className="p-5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4">
                      <div>
                        <h2 className="text-sm font-semibold text-slate-100">
                          Attacker Behavioral Profile Matrix
                        </h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                          Aggregated per source IP with IsolationForest scoring and TF-IDF payload clusters
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-3">
                        <div className="relative">
                          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                          <input
                            type="text"
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                            placeholder="Filter IP, ASN, country, command..."
                            className="pl-8 pr-3 py-1.5 w-60 bg-[#0B111C] border border-slate-800 rounded-md text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                          />
                        </div>

                        <div className="flex items-center gap-1 p-1 bg-[#0B111C] border border-slate-800 rounded-md">
                          {(['all', 'Anomalous Probe', 'Routine Scanner'] as const).map(
                            (tab) => (
                              <button
                                key={tab}
                                type="button"
                                onClick={() => setClassFilter(tab)}
                                className={`px-2.5 py-1 text-xs rounded transition-colors cursor-pointer whitespace-nowrap ${
                                  classFilter === tab
                                    ? 'bg-slate-800 text-slate-100 font-medium'
                                    : 'text-slate-400 hover:text-slate-200'
                                }`}
                              >
                                {tab === 'all' ? 'All' : tab}
                              </button>
                            )
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full text-left border-collapse text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 bg-[#0F172A]/60 text-slate-400">
                            <th className="py-3 px-4 font-medium whitespace-nowrap">Source IP</th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap">Classification</th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap">Origin / ASN</th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap text-right">
                              <button
                                type="button"
                                onClick={() => handleSort('anomaly_score')}
                                className="inline-flex items-center gap-1 hover:text-slate-100 cursor-pointer"
                              >
                                Anomaly <ArrowDownUp className="w-3 h-3" />
                              </button>
                            </th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap text-right">
                              <button
                                type="button"
                                onClick={() => handleSort('abuse_score')}
                                className="inline-flex items-center gap-1 hover:text-slate-100 cursor-pointer"
                              >
                                Abuse <ArrowDownUp className="w-3 h-3" />
                              </button>
                            </th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap text-right">
                              <button
                                type="button"
                                onClick={() => handleSort('auth_attempts')}
                                className="inline-flex items-center gap-1 hover:text-slate-100 cursor-pointer"
                              >
                                Auths <ArrowDownUp className="w-3 h-3" />
                              </button>
                            </th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap text-right">
                              <button
                                type="button"
                                onClick={() => handleSort('avg_pass_entropy')}
                                className="inline-flex items-center gap-1 hover:text-slate-100 cursor-pointer"
                              >
                                Entropy <ArrowDownUp className="w-3 h-3" />
                              </button>
                            </th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap text-right">
                              <button
                                type="button"
                                onClick={() => handleSort('command_count')}
                                className="inline-flex items-center gap-1 hover:text-slate-100 cursor-pointer"
                              >
                                Cmds <ArrowDownUp className="w-3 h-3" />
                              </button>
                            </th>
                            <th className="py-3 px-4 font-medium whitespace-nowrap">Payload Cluster</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/80">
                          {filteredProfiles.map((p) => {
                            const isSelected = selectedIp === p.src_ip;
                            return (
                              <tr
                                key={p.src_ip}
                                onClick={() =>
                                  setSelectedIp((prev) =>
                                    prev === p.src_ip ? null : p.src_ip
                                  )
                                }
                                className={`cursor-pointer transition-colors ${
                                  isSelected
                                    ? 'bg-slate-800/70'
                                    : 'hover:bg-slate-800/35'
                                }`}
                              >
                                <td className="py-2.5 px-4 font-mono tabular-nums text-slate-100 whitespace-nowrap">
                                  {p.src_ip}
                                </td>
                                <td className="py-2.5 px-4 whitespace-nowrap">
                                  <span
                                    className={
                                      p.is_anomaly
                                        ? 'text-red-400 font-medium'
                                        : 'text-sky-400'
                                    }
                                  >
                                    {p.classification}
                                  </span>
                                </td>
                                <td className="py-2.5 px-4 text-slate-300 max-w-[240px] truncate">
                                  {p.city}, {p.country} ·{' '}
                                  <span className="text-slate-500">{p.asn_org}</span>
                                </td>
                                <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-100">
                                  {p.anomaly_score.toFixed(3)}
                                </td>
                                <td
                                  className={`py-2.5 px-4 font-mono tabular-nums text-right ${
                                    p.abuse_score >= abuseThreshold
                                      ? 'text-red-400 font-medium'
                                      : p.abuse_score >= 60
                                      ? 'text-amber-400'
                                      : 'text-slate-300'
                                  }`}
                                >
                                  {p.abuse_score}
                                </td>
                                <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                                  {p.auth_attempts}
                                </td>
                                <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                                  {p.avg_pass_entropy.toFixed(2)}
                                </td>
                                <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-300">
                                  {p.command_count}
                                </td>
                                <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                                  {p.payload_cluster_label}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                </>
              )}
            </>
          )}

          {activeView === 'honeypot' && (
            <SshTerminalView
              recentEvents={events}
              onCaptureEvent={handleCaptureEvent}
            />
          )}

          {activeView === 'alerts' && (
            <section className="space-y-4">
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-100">
                    Triggered Security Alerts ({alerts.length})
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Dispatched by src/notifier.py when AbuseIPDB score &ge; {abuseThreshold} or
                    an anomalous interactive session is detected
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  DISCORD_WEBHOOK_URL · Console Banner
                </span>
              </div>

              {alerts.length === 0 ? (
                <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center text-xs text-slate-400">
                  No alerts meet the current abuse threshold ({abuseThreshold}/100) or interactive anomaly rules.
                </div>
              ) : (
                <div className="space-y-3">
                  {alerts.map((alert) => (
                    <div
                      key={alert.id}
                      className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5">
                          <ShieldAlert
                            className={`w-4 h-4 shrink-0 ${
                              alert.severity === 'CRITICAL'
                                ? 'text-red-400'
                                : alert.severity === 'HIGH'
                                ? 'text-amber-400'
                                : 'text-sky-400'
                            }`}
                          />
                          <h3 className="text-sm font-semibold text-slate-100">
                            {alert.title}
                          </h3>
                        </div>
                        <div className="text-xs font-mono tabular-nums text-slate-400 flex items-center gap-2">
                          <span
                            className={
                              alert.severity === 'CRITICAL'
                                ? 'text-red-400 font-medium'
                                : alert.severity === 'HIGH'
                                ? 'text-amber-400 font-medium'
                                : 'text-sky-400'
                            }
                          >
                            {alert.severity}
                          </span>
                          <span>·</span>
                          <span>{alert.channel}</span>
                        </div>
                      </div>

                      <p className="text-xs text-slate-300">{alert.summary}</p>

                      <div className="text-xs text-slate-400 font-mono flex flex-wrap items-center gap-3">
                        <span>Origin: {alert.country}</span>
                        <span>·</span>
                        <span>ASN: {alert.asn_org}</span>
                        <span>·</span>
                        <span>Abuse: {alert.abuse_score}/100</span>
                      </div>

                      {alert.command && (
                        <div className="bg-[#080D16] border border-slate-800 rounded px-3 py-2 font-mono text-xs text-emerald-300 overflow-x-auto">
                          $ {alert.command}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {activeView === 'codebase' && <CodebaseView />}
        </main>
      </div>
    </div>
  );
}
