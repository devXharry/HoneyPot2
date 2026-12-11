import type { AttackerProfile } from '../types';

interface AnomalyBarChartProps {
  profiles: AttackerProfile[];
  contamination: number;
  selectedIp: string | null;
  onSelectIp: (ip: string) => void;
}

export function AnomalyBarChart({
  profiles,
  contamination,
  selectedIp,
  onSelectIp,
}: AnomalyBarChartProps) {
  const topProfiles = profiles.slice(0, 10);

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
      <div className="flex flex-wrap items-baseline justify-between gap-4 mb-5">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Isolation Forest Anomaly Scores
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Normalized outlier scores ranked descending · active contamination threshold{' '}
            <span className="font-mono tabular-nums text-slate-200">
              {(contamination * 100).toFixed(0)}%
            </span>
          </p>
        </div>
        <span className="text-xs text-slate-400">
          Click any bar to inspect session details
        </span>
      </div>

      {topProfiles.length === 0 ? (
        <div className="py-12 text-center text-xs text-slate-400 border border-dashed border-slate-800 rounded-md">
          No attacker profiles scored yet.
        </div>
      ) : (
        <div className="space-y-2.5">
          {topProfiles.map((profile) => {
            const widthPct = Math.max(4, Math.min(100, profile.anomaly_score * 100));
            const isSelected = selectedIp === profile.src_ip;
            return (
              <button
                key={profile.src_ip}
                type="button"
                onClick={() => onSelectIp(profile.src_ip)}
                className={`w-full text-left grid grid-cols-[136px_1fr_64px_128px] items-center gap-4 px-2.5 py-1.5 rounded-md transition-colors ${
                  isSelected
                    ? 'bg-slate-800/80 ring-1 ring-slate-600'
                    : 'hover:bg-slate-800/40'
                }`}
              >
                <span className="font-mono text-xs text-slate-200 tabular-nums truncate">
                  {profile.src_ip}
                </span>

                <div className="h-2.5 bg-[#0B111C] rounded-sm overflow-hidden border border-slate-800/80">
                  <div
                    className={`h-full transition-all duration-200 ${
                      profile.is_anomaly ? 'bg-red-500' : 'bg-sky-500'
                    }`}
                    style={{ width: `${widthPct}%` }}
                  />
                </div>

                <span className="font-mono text-xs tabular-nums text-right text-slate-200">
                  {profile.anomaly_score.toFixed(3)}
                </span>

                <span
                  className={`text-xs text-right whitespace-nowrap ${
                    profile.is_anomaly ? 'text-red-400 font-medium' : 'text-slate-400'
                  }`}
                >
                  {profile.classification}
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
