import { useState } from 'react';
import type { AttackerProfile } from '../types';

interface GlobalAttackMapProps {
  profiles: AttackerProfile[];
  selectedIp: string | null;
  onSelectIp: (ip: string) => void;
}

// Simplified Natural-Earth-inspired continental polygons in equirectangular 720x360 projection
const CONTINENT_PATHS: string[] = [
  // North America
  'M 72 68 L 118 50 L 178 46 L 214 66 L 208 104 L 182 132 L 164 148 L 154 166 L 138 158 L 122 138 L 96 116 L 78 96 Z',
  // Greenland
  'M 232 24 L 274 22 L 282 48 L 254 66 L 234 52 Z',
  // South America
  'M 164 176 L 194 174 L 228 202 L 238 232 L 222 268 L 196 308 L 178 302 L 172 260 L 160 218 Z',
  // Europe
  'M 326 60 L 368 48 L 414 54 L 424 78 L 404 102 L 382 110 L 352 108 L 330 92 Z',
  // Africa
  'M 324 126 L 376 118 L 418 134 L 440 168 L 434 212 L 408 258 L 380 264 L 362 222 L 348 184 L 318 164 Z',
  // Asia
  'M 416 52 L 502 44 L 586 56 L 626 84 L 610 124 L 578 154 L 542 172 L 512 166 L 486 154 L 456 144 L 426 122 L 412 90 Z',
  // Japan / Korea Peninsula highlight
  'M 604 114 L 622 118 L 624 138 L 608 142 Z',
  // SE Asia / Indonesia
  'M 548 186 L 598 188 L 606 202 L 560 202 Z',
  // Australia
  'M 578 228 L 632 224 L 652 252 L 636 280 L 592 276 L 574 252 Z',
];

function projectPoint(lat: number, lon: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 720;
  const y = ((90 - lat) / 180) * 360;
  return { x, y };
}

export function GlobalAttackMap({
  profiles,
  selectedIp,
  onSelectIp,
}: GlobalAttackMapProps) {
  const [hovered, setHovered] = useState<AttackerProfile | null>(null);
  const geoProfiles = profiles.filter(
    (p) => p.latitude !== null && p.longitude !== null
  );

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col">
      <div className="flex items-baseline justify-between gap-4 mb-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Global Attack Origin Map
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            MaxMind GeoLite2 latitude/longitude projection sized by event volume
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs text-slate-400 shrink-0">
          <span className="flex items-center gap-1.5">
            <span className="inline-block w-2.5 h-2.5 rounded-sm bg-red-500" />
            Anomalous Probe
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block w-2.5 h-2.5 rounded-sm bg-sky-400" />
            Routine Scanner
          </span>
        </div>
      </div>

      <div className="relative flex-1 min-h-[280px] bg-[#0B111C] border border-slate-800/80 rounded-md overflow-hidden">
        {geoProfiles.length === 0 ? (
          <div className="absolute inset-0 flex items-center justify-center text-xs text-slate-400 px-6 text-center">
            No geolocated attacker telemetry available. Generate synthetic traffic or run an SSH session to plot attack origins.
          </div>
        ) : (
          <svg
            viewBox="0 0 720 360"
            className="w-full h-full block"
            role="img"
            aria-label="Global attack map of SSH honeypot source IPs"
          >
            {/* Graticule gridlines */}
            {[-60, -30, 0, 30, 60].map((lat) => {
              const { y } = projectPoint(lat, 0);
              return (
                <line
                  key={`lat-${lat}`}
                  x1={0}
                  y1={y}
                  x2={720}
                  y2={y}
                  stroke="#1E293B"
                  strokeWidth={lat === 0 ? 0.8 : 0.5}
                  strokeDasharray={lat === 0 ? undefined : '3 3'}
                />
              );
            })}
            {[-120, -60, 0, 60, 120].map((lon) => {
              const { x } = projectPoint(0, lon);
              return (
                <line
                  key={`lon-${lon}`}
                  x1={x}
                  y1={0}
                  x2={x}
                  y2={360}
                  stroke="#1E293B"
                  strokeWidth={0.5}
                  strokeDasharray="3 3"
                />
              );
            })}

            {/* Landmasses */}
            {CONTINENT_PATHS.map((d, idx) => (
              <path
                key={idx}
                d={d}
                fill="#172033"
                stroke="#273449"
                strokeWidth={0.9}
                strokeLinejoin="round"
              />
            ))}

            {/* Honeypot sensor anchor (Frankfurt/EU Sensor) */}
            {geoProfiles.map((profile) => {
              if (profile.latitude === null || profile.longitude === null) return null;
              const { x, y } = projectPoint(profile.latitude, profile.longitude);
              const radius = Math.min(13, Math.max(4.5, Math.sqrt(profile.event_count) * 2.1));
              const isSelected = selectedIp === profile.src_ip;
              const isAnomaly = profile.is_anomaly;
              const fill = isAnomaly ? '#EF4444' : '#38BDF8';

              return (
                <g
                  key={profile.src_ip}
                  className="cursor-pointer"
                  onMouseEnter={() => setHovered(profile)}
                  onMouseLeave={() => setHovered(null)}
                  onClick={() => onSelectIp(profile.src_ip)}
                >
                  {isAnomaly && (
                    <circle
                      cx={x}
                      cy={y}
                      r={radius + 5}
                      fill={fill}
                      fillOpacity={0.14}
                      stroke={fill}
                      strokeOpacity={0.45}
                      strokeWidth={0.8}
                    />
                  )}
                  <circle
                    cx={x}
                    cy={y}
                    r={radius}
                    fill={fill}
                    fillOpacity={isSelected ? 1 : 0.82}
                    stroke={isSelected ? '#F8FAFC' : '#0B111C'}
                    strokeWidth={isSelected ? 2 : 1}
                  />
                </g>
              );
            })}
          </svg>
        )}

        {hovered && (
          <div className="pointer-events-none absolute bottom-3 left-3 bg-[#111827]/95 border border-slate-700 rounded-md px-3.5 py-2.5 text-xs shadow-lg max-w-xs">
            <div className="flex items-center justify-between gap-4">
              <span className="font-mono font-semibold text-slate-100">
                {hovered.src_ip}
              </span>
              <span
                className={
                  hovered.is_anomaly
                    ? 'text-red-400 font-medium'
                    : 'text-sky-400 font-medium'
                }
              >
                {hovered.classification}
              </span>
            </div>
            <div className="text-slate-300 mt-1">
              {hovered.city}, {hovered.country} · {hovered.asn_org}
            </div>
            <div className="text-slate-400 font-mono tabular-nums mt-1.5 flex items-center gap-3">
              <span>Abuse {hovered.abuse_score}/100</span>
              <span>·</span>
              <span>Score {hovered.anomaly_score.toFixed(3)}</span>
              <span>·</span>
              <span>{hovered.command_count} cmds</span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
