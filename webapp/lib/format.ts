export function fmtTime(unixSec: number | null | undefined): string {
  if (!unixSec) return "—";
  const d = new Date(unixSec * 1000);
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function fmtDuration(startSec: number, endSec: number): string {
  if (!startSec || !endSec || endSec < startSec) return "—";
  const s = endSec - startSec;
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

export function shortPath(path: string, maxSegments = 3): string {
  const parts = path.split("/").filter(Boolean);
  if (parts.length <= maxSegments) return path;
  return ".../" + parts.slice(-maxSegments).join("/");
}

export function cweLabel(cwe: string | null): string {
  if (!cwe) return "";
  // "CWE-798: Use of Hard-coded Credentials" -> keep as-is, truncate title
  return cwe;
}

export const SEVERITIES = ["BLOCK", "HIGH", "MEDIUM", "LOW", "SUPPRESSED"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function severityRank(sev: string): number {
  const idx = SEVERITIES.indexOf(sev as Severity);
  return idx === -1 ? SEVERITIES.length : idx;
}
