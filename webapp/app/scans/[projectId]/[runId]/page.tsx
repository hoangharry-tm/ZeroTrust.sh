import Link from "next/link";
import { notFound } from "next/navigation";
import {
  getPoeResults,
  getProject,
  getRun,
  getSSVCScores,
  listFindingsForRun,
} from "@/lib/db";
import { fmtDuration, fmtTime } from "@/lib/format";
import FindingsBrowser from "@/app/components/FindingsBrowser";

export const dynamic = "force-dynamic";

export default async function ScanRunPage({
  params,
}: {
  params: Promise<{ projectId: string; runId: string }>;
}) {
  const { projectId, runId } = await params;
  const [project, run] = await Promise.all([
    getProject(projectId),
    getRun(runId),
  ]);
  if (!project || !run || run.project_id !== projectId) notFound();

  const findings = await listFindingsForRun(runId);
  const ids = findings.map((f) => f.finding_id);
  const [ssvcMap, poeMap] = await Promise.all([
    getSSVCScores(ids),
    getPoeResults(ids),
  ]);
  const enriched = findings.map((f) => ({
    ...f,
    ssvc: ssvcMap.get(f.finding_id),
    poe: poeMap.get(f.finding_id),
  }));

  const counts = {
    total: findings.length,
    BLOCK: findings.filter((f) => f.severity === "BLOCK").length,
    HIGH: findings.filter((f) => f.severity === "HIGH").length,
    MEDIUM: findings.filter((f) => f.severity === "MEDIUM").length,
    LOW: findings.filter((f) => f.severity === "LOW").length,
    SUPPRESSED: findings.filter((f) => f.severity === "SUPPRESSED").length,
  };

  return (
    <div className="min-h-screen flex flex-col">
      <header className="flex items-center justify-between px-5 h-12 border-b border-border bg-surface sticky top-0 z-40">
        <div className="flex items-center gap-3 min-w-0">
          <Link
            href="/"
            className="font-mono text-[13px] font-bold bg-gradient-to-r from-blue-400 via-indigo-400 to-purple-500 bg-clip-text text-transparent shrink-0"
          >
            ZeroTrust.sh
          </Link>
          <span className="text-border">|</span>
          <Link
            href={`/scans/${projectId}`}
            className="text-xs text-muted hover:text-primary truncate font-mono"
          >
            {project.project_id}
          </Link>
          <span className="text-border">/</span>
          <span className="text-xs text-faint truncate font-mono">
            {run.run_id}
          </span>
        </div>
        <Link
          href={`/scans/${projectId}`}
          className="text-xs text-muted hover:text-primary shrink-0"
        >
          ← All runs
        </Link>
      </header>

      {/* Summary bar */}
      <div className="flex items-stretch border-b border-border bg-surface overflow-x-auto sticky top-12 z-30">
        <SummaryCell label="Total" value={counts.total} colorClass="text-primary" />
        <SummaryCell label="Block" value={counts.BLOCK} colorClass="text-red" />
        <SummaryCell label="High" value={counts.HIGH} colorClass="text-yellow" />
        <SummaryCell label="Medium" value={counts.MEDIUM} colorClass="text-blue" />
        <SummaryCell label="Low" value={counts.LOW} colorClass="text-muted" />
        <SummaryCell
          label="Suppressed"
          value={counts.SUPPRESSED}
          colorClass="text-faint"
          last
        />
        <div className="flex-1 flex items-center px-5 gap-2 flex-wrap">
          <MetaTag>{run.scan_mode}</MetaTag>
          {run.files_scanned > 0 && <MetaTag>{run.files_scanned} files</MetaTag>}
          <MetaTag>{fmtDuration(run.started_at, run.finished_at)}</MetaTag>
          <MetaTag dotColor={run.status === "complete" ? "bg-green" : "bg-yellow"}>
            {run.status}
          </MetaTag>
          <MetaTag>{fmtTime(run.started_at)}</MetaTag>
        </div>
      </div>

      <main className="flex-1 max-w-[1400px] w-full mx-auto px-6 py-6">
        <FindingsBrowser findings={enriched} />
      </main>
    </div>
  );
}

function SummaryCell({
  label,
  value,
  colorClass,
  last,
}: {
  label: string;
  value: number;
  colorClass: string;
  last?: boolean;
}) {
  return (
    <div
      className={`flex flex-col gap-0.5 px-5 py-2.5 min-w-[88px] ${
        last ? "" : "border-r border-border"
      }`}
    >
      <span className={`font-mono text-xl font-bold leading-tight ${colorClass}`}>
        {value}
      </span>
      <span className="text-[10px] font-semibold uppercase tracking-wide text-muted">
        {label}
      </span>
    </div>
  );
}

function MetaTag({
  children,
  dotColor,
}: {
  children: React.ReactNode;
  dotColor?: string;
}) {
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-muted border border-border rounded-md px-2 py-0.5">
      {dotColor && <span className={`w-1.5 h-1.5 rounded-full ${dotColor}`} />}
      {children}
    </span>
  );
}
