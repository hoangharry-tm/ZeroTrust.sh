import Link from "next/link";
import { listProjectsWithLatestRun } from "@/lib/db";
import { fmtDuration, fmtTime, shortPath } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function ProjectsPage() {
  const projects = await listProjectsWithLatestRun();

  return (
    <div className="min-h-screen flex flex-col">
      <header className="flex items-center justify-between px-5 h-12 border-b border-border bg-surface sticky top-0 z-40">
        <div className="flex items-center gap-3">
          <div className="w-6 h-6 rounded-md bg-gradient-to-br from-blue-400 via-indigo-400 to-purple-500 flex items-center justify-center text-[11px] font-bold text-black">
            Z
          </div>
          <span className="font-mono text-[13px] font-bold bg-gradient-to-r from-blue-400 via-indigo-400 to-purple-500 bg-clip-text text-transparent">
            ZeroTrust.sh
          </span>
          <span className="text-border">|</span>
          <span className="text-xs text-muted">Scan Results</span>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-8">
        <div className="flex items-baseline justify-between mb-6">
          <h1 className="text-lg font-semibold text-primary">Projects</h1>
          <span className="text-xs text-muted">
            {projects.length} project{projects.length === 1 ? "" : "s"}
          </span>
        </div>

        {projects.length === 0 ? (
          <div className="border border-border-dim rounded-lg bg-surface p-10 text-center text-muted text-sm">
            No projects found in the database yet — run a scan to populate
            results.
          </div>
        ) : (
          <div className="grid gap-3">
            {projects.map((p) => {
              const status = p.latest_status ?? "unknown";
              const statusColor =
                status === "complete"
                  ? "text-green"
                  : status === "running"
                    ? "text-yellow"
                    : "text-muted";
              return (
                <Link
                  key={p.project_id}
                  href={`/scans/${p.project_id}`}
                  className="group block border border-border rounded-lg bg-surface hover:border-muted transition-colors px-5 py-4"
                >
                  <div className="flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-[13px] font-semibold text-primary truncate">
                          {p.project_id}
                        </span>
                        {p.primary_language && (
                          <span className="text-[10px] font-mono border border-border-dim rounded px-1.5 py-0.5 text-muted">
                            {p.primary_language}
                          </span>
                        )}
                      </div>
                      <div
                        className="text-[11px] font-mono text-faint truncate"
                        title={p.root_path}
                      >
                        {shortPath(p.root_path, 4)}
                      </div>
                    </div>
                    <div className="flex items-center gap-6 shrink-0">
                      <div className="text-right">
                        <div className="text-[10px] uppercase tracking-wide text-muted">
                          Findings
                        </div>
                        <div className="font-mono text-sm font-semibold text-primary">
                          {p.total_findings}
                        </div>
                      </div>
                      <div className="text-right">
                        <div className="text-[10px] uppercase tracking-wide text-muted">
                          Runs
                        </div>
                        <div className="font-mono text-sm font-semibold text-primary">
                          {p.run_count}
                        </div>
                      </div>
                      <div className="text-right">
                        <div className="text-[10px] uppercase tracking-wide text-muted">
                          Last scan
                        </div>
                        <div className={`font-mono text-xs ${statusColor}`}>
                          {status}
                          {p.latest_started_at && p.latest_finished_at ? (
                            <span className="text-faint">
                              {" "}
                              ·{" "}
                              {fmtDuration(
                                p.latest_started_at,
                                p.latest_finished_at,
                              )}
                            </span>
                          ) : null}
                        </div>
                      </div>
                    </div>
                  </div>
                  <div className="mt-2 text-[11px] text-faint">
                    Last scanned {fmtTime(p.last_scanned_at)}
                  </div>
                </Link>
              );
            })}
          </div>
        )}
      </main>
    </div>
  );
}
