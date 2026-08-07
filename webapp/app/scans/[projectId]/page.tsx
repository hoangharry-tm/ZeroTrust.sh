import Link from "next/link";
import { notFound } from "next/navigation";
import { getProject, listRunsForProject } from "@/lib/db";
import { fmtDuration, fmtTime } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function ProjectRunsPage({
  params,
}: {
  params: Promise<{ projectId: string }>;
}) {
  const { projectId } = await params;
  const project = await getProject(projectId);
  if (!project) notFound();

  const runs = await listRunsForProject(projectId);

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
          <span className="text-xs text-muted truncate font-mono">
            {project.project_id}
          </span>
        </div>
        <Link href="/" className="text-xs text-muted hover:text-primary">
          ← All projects
        </Link>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-8">
        <div className="mb-6">
          <h1 className="text-lg font-semibold text-primary font-mono mb-1">
            {project.project_id}
          </h1>
          <div className="text-xs text-faint font-mono">{project.root_path}</div>
        </div>

        <div className="flex items-baseline justify-between mb-3">
          <h2 className="text-sm font-semibold text-muted uppercase tracking-wide">
            Scan Runs
          </h2>
          <span className="text-xs text-muted">{runs.length} runs</span>
        </div>

        {runs.length === 0 ? (
          <div className="border border-border-dim rounded-lg bg-surface p-10 text-center text-muted text-sm">
            No scan runs recorded for this project.
          </div>
        ) : (
          <div className="grid gap-2">
            {runs.map((r) => {
              const statusColor =
                r.status === "complete"
                  ? "text-green"
                  : r.status === "running"
                    ? "text-yellow"
                    : "text-muted";
              return (
                <Link
                  key={r.run_id}
                  href={`/scans/${projectId}/${r.run_id}`}
                  className="flex items-center justify-between gap-4 border border-border rounded-lg bg-surface hover:border-muted transition-colors px-5 py-3"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span
                      className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                        r.status === "complete"
                          ? "bg-green"
                          : r.status === "running"
                            ? "bg-yellow"
                            : "bg-faint"
                      }`}
                    />
                    <span className="font-mono text-xs text-primary truncate">
                      {r.run_id}
                    </span>
                    <span className={`font-mono text-[11px] ${statusColor}`}>
                      {r.status}
                    </span>
                  </div>
                  <div className="flex items-center gap-6 shrink-0 text-right">
                    <div>
                      <div className="text-[10px] uppercase text-muted">
                        Findings
                      </div>
                      <div className="font-mono text-sm text-primary">
                        {r.findings_total}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-muted">
                        Files
                      </div>
                      <div className="font-mono text-sm text-primary">
                        {r.files_scanned}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-muted">
                        Duration
                      </div>
                      <div className="font-mono text-xs text-muted">
                        {fmtDuration(r.started_at, r.finished_at)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] uppercase text-muted">
                        Started
                      </div>
                      <div className="font-mono text-xs text-muted">
                        {fmtTime(r.started_at)}
                      </div>
                    </div>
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
