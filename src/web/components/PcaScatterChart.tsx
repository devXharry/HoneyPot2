import { useState } from 'react';
import type { AttackerProfile } from '../types';

interface PcaScatterChartProps {
  profiles: AttackerProfile[];
  selectedIp: string | null;
  onSelectIp: (ip: string) => void;
}

export function PcaScatterChart({
  profiles,
  selectedIp,
  onSelectIp,
}: PcaScatterChartProps) {
  const [hovered, setHovered] = useState<AttackerProfile | null>(null);

  const width = 480;
  const height = 290;
  const pad = { top: 20, right: 20, bottom: 36, left: 42 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const xs = profiles.map((p) => p.pca_x);
  const ys = profiles.map((p) => p.pca_y);
  const minX = xs.length ? Math.min(...xs, -1) - 0.5 : -2;
  const maxX = xs.length ? Math.max(...xs, 1) + 0.5 : 2;
  const minY = ys.length ? Math.min(...ys, -1) - 0.5 : -2;
  const maxY = ys.length ? Math.max(...ys, 1) + 0.5 : 2;

  const mapX = (val: number) =>
    pad.left + ((val - minX) / Math.max(0.001, maxX - minX)) * plotW;
  const mapY = (val: number) =>
    pad.top + plotH - ((val - minY) / Math.max(0.001, maxY - minY)) * plotH;

  const zeroX = mapX(0);
  const zeroY = mapY(0);

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col">
      <div className="flex items-baseline justify-between gap-4 mb-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            2D PCA Behavioral Cluster Space
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Routine Scanners vs. Anomalous Probes across 6 standardized features
          </p>
        </div>
        <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">
          n = {profiles.length}
        </span>
      </div>

      <div className="relative flex-1 min-h-[280px] bg-[#0B111C] border border-slate-800/80 rounded-md overflow-hidden">
        {profiles.length === 0 ? (
          <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-400 px-6 text-center">
            Waiting for attacker sessions to compute principal components.
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="w-full h-full block"
            role="img"
            aria-label="2D PCA cluster scatter plot"
          >
            {/* Gridlines */}
            {[0, 0.25, 0.5, 0.75, 1].map((t) => {
              const x = pad.left + t * plotW;
              const y = pad.top + t * plotH;
              return (
                <g key={t}>
                  <line
                    x1={x}
                    y1={pad.top}
                    x2={x}
                    y2={pad.top + plotH}
                    stroke="#1E293B"
                    strokeWidth={0.6}
                  />
                  <line
                    x1={pad.left}
                    y1={y}
                    x2={pad.left + plotW}
                    y2={y}
                    stroke="#1E293B"
                    strokeWidth={0.6}
                  />
                </g>
              );
            })}

            {/* Zero axes */}
            {zeroX >= pad.left && zeroX <= pad.left + plotW && (
              <line
                x1={zeroX}
                y1={pad.top}
                x2={zeroX}
                y2={pad.top + plotH}
                stroke="#334155"
                strokeWidth={1}
                strokeDasharray="4 3"
              />
            )}
            {zeroY >= pad.top && zeroY <= pad.top + plotH && (
              <line
                x1={pad.left}
                y1={zeroY}
                x2={pad.left + plotW}
                y2={zeroY}
                stroke="#334155"
                strokeWidth={1}
                strokeDasharray="4 3"
              />
            )}

            {/* Axis Labels */}
            <text
              x={pad.left + plotW / 2}
              y={height - 10}
              textAnchor="middle"
              fill="#94A3B8"
              fontSize={10}
              fontFamily="JetBrains Mono, monospace"
            >
              Principal Component 1
            </text>
            <text
              x={14}
              y={pad.top + plotH / 2}
              textAnchor="middle"
              fill="#94A3B8"
              fontSize={10}
              fontFamily="JetBrains Mono, monospace"
              transform={`rotate(-90 14 ${pad.top + plotH / 2})`}
            >
              Principal Component 2
            </text>

            {/* Points */}
            {profiles.map((p) => {
              const cx = mapX(p.pca_x);
              const cy = mapY(p.pca_y);
              const r = Math.min(10, Math.max(4.5, Math.sqrt(p.event_count) * 1.7));
              const fill = p.is_anomaly ? '#EF4444' : '#38BDF8';
              const isSelected = selectedIp === p.src_ip;

              return (
                <g
                  key={p.src_ip}
                  className="cursor-pointer"
                  onMouseEnter={() => setHovered(p)}
                  onMouseLeave={() => setHovered(null)}
                  onClick={() => onSelectIp(p.src_ip)}
                >
                  {p.payload_cluster === 1 ? (
                    // Diamond for Dropper & Malware Staging
                    <polygon
                      points={`${cx},${cy - r - 1} ${cx + r + 1},${cy} ${cx},${cy + r + 1} ${cx - r - 1},${cy}`}
                      fill={fill}
                      fillOpacity={isSelected ? 1 : 0.85}
                      stroke={isSelected ? '#F8FAFC' : '#0B111C'}
                      strokeWidth={isSelected ? 1.8 : 1}
                    />
                  ) : p.payload_cluster === 2 ? (
                    // Square for Host Reconnaissance
                    <rect
                      x={cx - r}
                      y={cy - r}
                      width={r * 2}
                      height={r * 2}
                      fill={fill}
                      fillOpacity={isSelected ? 1 : 0.85}
                      stroke={isSelected ? '#F8FAFC' : '#0B111C'}
                      strokeWidth={isSelected ? 1.8 : 1}
                    />
                  ) : (
                    // Circle for Brute-Force / Other
                    <circle
                      cx={cx}
                      cy={cy}
                      r={r}
                      fill={fill}
                      fillOpacity={isSelected ? 1 : 0.85}
                      stroke={isSelected ? '#F8FAFC' : '#0B111C'}
                      strokeWidth={isSelected ? 1.8 : 1}
                    />
                  )}
                </g>
              );
            })}
          </svg>
        )}

        {hovered && (
          <div className="pointer-events-none absolute top-3 right-3 bg-[#111827]/95 border border-slate-700 rounded-md px-3 py-2 text-xs shadow-lg">
            <div className="font-mono font-semibold text-slate-100">
              {hovered.src_ip}
            </div>
            <div className="text-slate-400 mt-0.5">{hovered.payload_cluster_label}</div>
            <div className="font-mono tabular-nums text-slate-300 mt-1">
              PCA ({hovered.pca_x.toFixed(2)}, {hovered.pca_y.toFixed(2)}) · Entropy{' '}
              {hovered.avg_pass_entropy.toFixed(2)}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
