import type { IncidentSeverity } from "@f0/deception-shared";
import { Badge } from "./ui/badge.js";

/** The badge variant of each severity; a record, so a new level must be given one. */
const VARIANT: Record<IncidentSeverity, "critical" | "high" | "medium" | "low"> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function SeverityBadge({ severity }: { severity: IncidentSeverity }) {
  return (
    <Badge variant={VARIANT[severity]} className="font-mono uppercase">
      {severity}
    </Badge>
  );
}
