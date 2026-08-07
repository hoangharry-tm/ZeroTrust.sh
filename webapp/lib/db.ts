import { Pool, types } from "pg";

// findings.line_start/line_end are bigint (OID 20) and confidence is numeric
// (OID 1700) — pg's driver returns both as strings by default to avoid
// precision loss. These columns only ever hold unix timestamps, line
// numbers, and 0–1 floats, all well within JS's safe integer/float range,
// so parse them eagerly rather than pushing string-parsing into every
// call site.
types.setTypeParser(20, (val) => parseInt(val, 10));
types.setTypeParser(1700, (val) => parseFloat(val));

// Single pooled connection to the same Postgres instance the Go scanner
// writes to (see pkg/postgres/postgres.go — same DSN convention,
// $DATABASE_URL). Reused across requests via a global to survive Next.js
// dev-server hot reloads without exhausting connections.
declare global {
  // eslint-disable-next-line no-var
  var __ztPool: Pool | undefined;
}

export const pool =
  global.__ztPool ??
  new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 5,
  });

if (process.env.NODE_ENV !== "production") {
  global.__ztPool = pool;
}

export type Project = {
  project_id: string;
  root_path: string;
  primary_language: string | null;
  first_seen_at: number;
  last_scanned_at: number;
};

export type ScanRun = {
  run_id: string;
  project_id: string;
  started_at: number;
  finished_at: number;
  scan_mode: string;
  files_scanned: number;
  findings_total: number;
  status: string;
};

export type Finding = {
  finding_id: string;
  project_id: string;
  run_id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  cwe: string | null;
  severity: string;
  confidence: number;
  source_path: string;
  rule_id: string | null;
  matched_code: string | null;
  justification: string | null;
  suppress_reason: string | null;
  patch: string | null;
  patch_status: string | null;
  first_seen_at: number;
  last_seen_at: number;
};

export type SSVCScore = {
  finding_id: string;
  exploitation: string | null;
  automatable: string | null;
  technical_impact: string | null;
};

export type PoeResult = {
  finding_id: string;
  status: string | null;
  confidence: number | null;
  business_impact_tier: string | null;
  exec_summary: string | null;
};

export async function listProjectsWithLatestRun() {
  const { rows } = await pool.query<
    Project & {
      latest_run_id: string | null;
      latest_status: string | null;
      latest_started_at: number | null;
      latest_finished_at: number | null;
      latest_findings_total: number | null;
      run_count: number;
      total_findings: number;
    }
  >(`
    select
      p.project_id, p.root_path, p.primary_language, p.first_seen_at, p.last_scanned_at,
      lr.run_id as latest_run_id,
      lr.status as latest_status,
      lr.started_at as latest_started_at,
      lr.finished_at as latest_finished_at,
      lr.findings_total as latest_findings_total,
      coalesce(rc.run_count, 0) as run_count,
      coalesce(fc.total_findings, 0) as total_findings
    from projects p
    left join lateral (
      select run_id, status, started_at, finished_at, findings_total
      from scan_runs where project_id = p.project_id
      order by started_at desc limit 1
    ) lr on true
    left join lateral (
      select count(*) as run_count from scan_runs where project_id = p.project_id
    ) rc on true
    left join lateral (
      select count(*) as total_findings from findings where project_id = p.project_id
    ) fc on true
    order by p.last_scanned_at desc
  `);
  return rows;
}

export async function getProject(projectId: string) {
  const { rows } = await pool.query<Project>(
    `select * from projects where project_id = $1`,
    [projectId],
  );
  return rows[0] ?? null;
}

export async function listRunsForProject(projectId: string) {
  const { rows } = await pool.query<ScanRun>(
    `select * from scan_runs where project_id = $1 order by started_at desc`,
    [projectId],
  );
  return rows;
}

export async function getRun(runId: string) {
  const { rows } = await pool.query<ScanRun>(
    `select * from scan_runs where run_id = $1`,
    [runId],
  );
  return rows[0] ?? null;
}

export async function listFindingsForRun(runId: string) {
  const { rows } = await pool.query<Finding>(
    `select * from findings where run_id = $1 order by
       case severity
         when 'BLOCK' then 0
         when 'HIGH' then 1
         when 'MEDIUM' then 2
         when 'LOW' then 3
         else 4
       end, confidence desc, file_path`,
    [runId],
  );
  return rows;
}

export async function listFindingsForProject(projectId: string) {
  const { rows } = await pool.query<Finding>(
    `select * from findings where project_id = $1 order by
       case severity
         when 'BLOCK' then 0
         when 'HIGH' then 1
         when 'MEDIUM' then 2
         when 'LOW' then 3
         else 4
       end, confidence desc, file_path`,
    [projectId],
  );
  return rows;
}

export async function getSSVCScores(findingIds: string[]) {
  if (findingIds.length === 0) return new Map<string, SSVCScore>();
  const { rows } = await pool.query<SSVCScore>(
    `select * from ssvc_scores where finding_id = any($1)`,
    [findingIds],
  );
  return new Map(rows.map((r) => [r.finding_id, r]));
}

export async function getPoeResults(findingIds: string[]) {
  if (findingIds.length === 0) return new Map<string, PoeResult>();
  const { rows } = await pool.query<PoeResult>(
    `select * from poe_results where finding_id = any($1)`,
    [findingIds],
  );
  return new Map(rows.map((r) => [r.finding_id, r]));
}
