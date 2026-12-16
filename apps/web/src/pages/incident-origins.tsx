// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { ComposableMap, Geographies, Geography, Marker } from "react-simple-maps";
import { numericToAlpha2 } from "i18n-iso-countries";
import geoData from "world-atlas/countries-110m.json";
import { api, type DashboardStats } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { useServerStatus } from "@/lib/server-status";
import { InertText } from "@/lib/inert-text";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export default function IncidentOrigins() {
  const { status } = useServerStatus();
  const { data, error } = usePoll(() => api.getStats(), 30_000);
  return <>
    {error && <p role="alert" className="text-danger">{error}</p>}
    {data && status && <GeoMapPanel points={data.geoPoints} countries={data.byCountry} geoipEnabled={status.geoipEnabled} />}
  </>;
}

/** World map of incident origins, from GeoIP lat/lon enrichment.
 *  Auto-fits the frame to the current data extent (falls back to a
 *  full-world frame when there's little data); countries with hits are
 *  tinted; Antarctica is dropped to reclaim vertical space. */
const ANTARCTICA_ID = "010";

interface MapFrame {
  center: [number, number];
  scale: number;
}

const WORLD_FRAME: MapFrame = { center: [10, 45], scale: 140 };

function computeFrame(points: DashboardStats["geoPoints"]): MapFrame {
  if (points.length === 0) return WORLD_FRAME;
  const total = points.reduce((n, p) => n + p.count, 0);
  const cLat = points.reduce((n, p) => n + p.lat * p.count, 0) / total;
  const cLon = points.reduce((n, p) => n + p.lon * p.count, 0) / total;
  let deltaLon = 0;
  let deltaLat = 0;
  for (const p of points) {
    deltaLon = Math.max(deltaLon, Math.abs(p.lon - cLon));
    deltaLat = Math.max(deltaLat, Math.abs(p.lat - cLat));
  }
  // Full spans (clamped so tiny clusters don't over-zoom).
  deltaLon = Math.max(deltaLon * 2, 24);
  deltaLat = Math.max(deltaLat * 2, 18);
  // geoMercator: the world spans 2π·scale px wide, π·scale px tall.
  const scaleX = (800 * 360) / (2 * Math.PI * deltaLon);
  const scaleY = (450 * 180) / (Math.PI * deltaLat);
  const scale = Math.min(800, Math.max(WORLD_FRAME.scale, Math.min(scaleX, scaleY) * 0.85));
  return { center: [cLon, Math.max(-60, Math.min(70, cLat))], scale };
}

function GeoMapPanel({
  points,
  countries,
  geoipEnabled,
}: {
  points: DashboardStats["geoPoints"];
  countries: DashboardStats["byCountry"];
  geoipEnabled: boolean;
}) {
  const max = Math.max(1, ...points.map((p) => p.count));
  const hitCountries = new Set(points.map((p) => p.country).filter(Boolean));
  const frame = computeFrame(points);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Incident origins</CardTitle>
        <CardDescription>
          {geoipEnabled
            ? "source-IP geolocation"
            : "source-IP geolocation — set F0_GEOIP_DB on the API to enable"}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        <ComposableMap
          projection="geoMercator"
          projectionConfig={{ scale: frame.scale, center: frame.center }}
          className="h-52 w-full"
        >
          <Geographies geography={geoData}>
            {({ geographies }) =>
              geographies
                .filter((geo) => geo.id !== ANTARCTICA_ID)
                .map((geo) => {
                  const hit = hitCountries.has(numericToAlpha2(String(geo.id)) ?? "");
                  return (
                    <Geography
                      key={geo.rsmKey}
                      geography={geo}
                      fill={hit ? "var(--color-accent-dim)" : "var(--color-border-strong)"}
                      stroke={hit ? "var(--color-accent)" : "var(--color-border)"}
                      strokeOpacity={hit ? 0.5 : 1}
                      strokeWidth={hit ? 0.7 : 0.4}
                      style={{
                        default: { outline: "none" },
                        hover: { outline: "none", fill: "var(--color-muted)" },
                        pressed: { outline: "none" },
                      }}
                    />
                  );
                })
            }
          </Geographies>
          {points.map((p, i) => (
            <Marker key={i} coordinates={[p.lon, p.lat]}>
              <circle
                r={2.5 + (p.count / max) * 6}
                fill="var(--color-accent)"
                fillOpacity={0.85}
                stroke="var(--color-accent)"
                strokeOpacity={0.25}
                strokeWidth={5}
              >
                <title>{`${p.country ?? "unknown"}: ${p.count} incident(s)`}</title>
              </circle>
            </Marker>
          ))}
        </ComposableMap>
        {countries.length > 0 ? (
          <div className="flex flex-wrap gap-x-4 gap-y-1 pt-1">
            {countries.slice(0, 5).map((c) => (
              <span key={c.country} className="font-mono text-xs text-muted">
                <InertText value={c.country} /> <span className="text-accent">{c.count}</span>
              </span>
            ))}
          </div>
        ) : (
          <p className="text-xs text-faint">
            No geolocated incidents yet — markers appear here as enriched
            incidents arrive.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
