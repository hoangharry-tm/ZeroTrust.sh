"use client";

import { useMemo, useState } from "react";
import type { Finding, PoeResult, SSVCScore } from "@/lib/db";
import { SEVERITIES, severityRank } from "@/lib/format";

type EnrichedFinding = Finding & {
  ssvc?: SSVCScore;
  poe?: PoeResult;
};

export default function FindingsBrowser({
  findings,
}: {
  findings: EnrichedFinding[];
}) {
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [cweFilter, setCweFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const f of findings) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [findings]);

  const cweGroups = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of findings) {
      if (!f.cwe) continue;
      m.set(f.cwe, (m.get(f.cwe) ?? 0) + 1);
    }
    return Array.from(m.entries()).sort((a, b) => b[1] - a[1]);
  }, [findings]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings
      .filter((f) => sevFilter === "all" || f.severity === sevFilter)
      .filter((f) => cweFilter === "all" || f.cwe === cweFilter)
      .filter((f) => {
        if (!q) return true;
        return (
          f.file_path.toLowerCase().includes(q) ||
          (f.cwe ?? "").toLowerCase().includes(q) ||
          (f.justification ?? "").toLowerCase().includes(q) ||
          (f.rule_id ?? "").toLowerCase().includes(q)
        );
      })
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  }, [findings, sevFilter, cweFilter, search]);

  function toggle(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <div className="grid grid-cols-[220px_1fr] gap-6 items-start">
      {/* Sidebar */}
      <aside className="sticky top-[96px] flex flex-col gap-5">
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wide text-muted mb-2 px-1">
            Severity
          </div>
          <FilterBtn
            active={sevFilter === "all"}
            onClick={() => setSevFilter("all")}
            label="All findings"
            count={findings.length}
          />
          {SEVERITIES.map((sev) => (
            <FilterBtn
              key={sev}
              active={sevFilter === sev}
              onClick={() => setSevFilter(sev)}
              label={sev.charAt(0) + sev.slice(1).toLowerCase()}
              count={counts[sev] ?? 0}
              dotClass={`sev-dot-${sev}`}
            />
          ))}
        </div>

        {cweGroups.length > 0 && (
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-wide text-muted mb-2 px-1">
              CWE
            </div>
            <div className="max-h-[420px] overflow-y-auto pr-1">
              <FilterBtn
                active={cweFilter === "all"}
                onClick={() => setCweFilter("all")}
                label="All CWEs"
                count={findings.filter((f) => f.cwe).length}
              />
              {cweGroups.map(([cwe, count]) => (
                <FilterBtn
                  key={cwe}
                  active={cweFilter === cwe}
                  onClick={() => setCweFilter(cwe)}
                  label={cwe.replace(/^CWE-\d+:\s*/, "")}
                  sublabel={cwe.match(/^CWE-\d+/)?.[0]}
                  count={count}
                />
              ))}
            </div>
          </div>
        )}
      </aside>

      {/* Findings list */}
      <div className="min-w-0">
        <div className="flex items-center gap-3 mb-4">
          <span className="text-xs text-muted whitespace-nowrap">
            <strong className="text-primary font-semibold">
              {filtered.length}
            </strong>{" "}
            findings
          </span>
          <input
            type="text"
            placeholder="Search findings, files, CWE..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="flex-1 h-8 bg-surface border border-border rounded-md px-3 text-xs font-mono outline-none focus:border-blue placeholder:text-faint"
          />
        </div>

        {filtered.length === 0 ? (
          <div className="border border-border-dim rounded-lg bg-surface p-10 text-center text-muted text-sm">
            No findings match the current filters.
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            {filtered.map((f) => (
              <FindingCard
                key={f.finding_id}
                finding={f}
                expanded={expanded.has(f.finding_id)}
                onToggle={() => toggle(f.finding_id)}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function FilterBtn({
  active,
  onClick,
  label,
  sublabel,
  count,
  dotClass,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
  sublabel?: string;
  count: number;
  dotClass?: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`w-full flex items-center justify-between gap-2 px-2 py-1.5 mb-0.5 rounded-md text-xs text-left transition-colors ${
        active
          ? "bg-blue-500/10 text-blue"
          : "text-muted hover:bg-hover hover:text-primary"
      }`}
    >
      <span className="flex items-center gap-1.5 min-w-0">
        {dotClass && <SevDot severity={dotClass.replace("sev-dot-", "")} />}
        <span className="truncate">
          {label}
          {sublabel && (
            <span className="text-faint ml-1 font-mono text-[10px]">
              {sublabel}
            </span>
          )}
        </span>
      </span>
      <span
        className={`font-mono text-[10px] rounded-full px-1.5 py-0.5 shrink-0 ${
          active ? "bg-blue-500/15 text-blue" : "bg-border-dim text-faint"
        }`}
      >
        {count}
      </span>
    </button>
  );
}

function SevDot({ severity }: { severity: string }) {
  const color =
    severity === "BLOCK"
      ? "bg-red"
      : severity === "HIGH"
        ? "bg-yellow"
        : severity === "MEDIUM"
          ? "bg-blue"
          : severity === "LOW"
            ? "bg-muted"
            : "bg-faint";
  return <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${color}`} />;
}

function FindingCard({
  finding,
  expanded,
  onToggle,
}: {
  finding: EnrichedFinding;
  expanded: boolean;
  onToggle: () => void;
}) {
  const [tab, setTab] = useState<"evidence" | "ssvc" | "poe" | "patch">(
    "evidence",
  );
  const f = finding;
  const hasPoe = !!f.poe;
  const hasPatch = !!f.patch;

  return (
    <div
      className={`border border-border border-l-[3px] rounded-lg bg-surface overflow-hidden transition-colors border-l-sev-${f.severity} ${
        expanded ? "border-muted" : "hover:border-muted"
      }`}
    >
      <div
        role="button"
        tabIndex={0}
        onClick={onToggle}
        className="flex items-center gap-2.5 px-3.5 py-3 cursor-pointer select-none"
      >
        <span className={`sev-badge sev-${f.severity} shrink-0`}>
          {f.severity}
        </span>
        <span
          className={`flex-1 min-w-0 text-[13px] font-medium text-primary ${
            expanded ? "" : "truncate"
          }`}
        >
          {f.justification || f.rule_id || "Untitled finding"}
        </span>
        <div className="flex items-center gap-2 shrink-0">
          <span className="font-mono text-[11px] text-faint truncate max-w-[220px] hidden sm:inline">
            {shortenPath(f.file_path)}
            {f.line_start ? `:${f.line_start}` : ""}
          </span>
          {f.cwe && (
            <span className="font-mono text-[10px] text-muted border border-border-dim rounded px-1.5 py-0.5 hidden md:inline">
              {f.cwe.match(/^CWE-\d+/)?.[0] ?? f.cwe}
            </span>
          )}
          <svg
            width="14"
            height="14"
            viewBox="0 0 16 16"
            fill="none"
            className={`text-faint transition-transform shrink-0 ${expanded ? "rotate-90" : ""}`}
          >
            <path
              d="M6 4l4 4-4 4"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-border">
          <div className="flex border-b border-border-dim px-3.5 bg-base">
            <Tab active={tab === "evidence"} onClick={() => setTab("evidence")}>
              Evidence
            </Tab>
            <Tab active={tab === "ssvc"} onClick={() => setTab("ssvc")}>
              SSVC Scores
            </Tab>
            {hasPoe && (
              <Tab active={tab === "poe"} onClick={() => setTab("poe")}>
                PoE Context
              </Tab>
            )}
            {hasPatch && (
              <Tab active={tab === "patch"} onClick={() => setTab("patch")}>
                Patch
              </Tab>
            )}
          </div>

          <div className="p-4">
            {tab === "evidence" && <EvidenceTab f={f} />}
            {tab === "ssvc" && <SSVCTab f={f} />}
            {tab === "poe" && hasPoe && <PoeTab f={f} />}
            {tab === "patch" && hasPatch && <PatchTab f={f} />}
          </div>
        </div>
      )}
    </div>
  );
}

function Tab({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={`text-[11px] font-medium px-3.5 py-2.5 border-b-2 -mb-px transition-colors ${
        active
          ? "text-blue border-blue"
          : "text-muted border-transparent hover:text-primary"
      }`}
    >
      {children}
    </button>
  );
}

function EvidenceTab({ f }: { f: EnrichedFinding }) {
  const isSuppressed = f.severity === "SUPPRESSED";
  return (
    <div className="flex flex-col gap-2.5">
      {f.justification && (
        <div className="text-[11px] text-faint border-l-2 border-border pl-2 py-1 break-words">
          <span className="font-semibold mr-1">Pipeline audit:</span>
          {f.justification}
        </div>
      )}
      {isSuppressed && f.suppress_reason && (
        <InfoNote>Auto-suppressed: {f.suppress_reason}</InfoNote>
      )}
      {f.matched_code ? (
        <CodeSnippet
          code={f.matched_code}
          lineStart={f.line_start}
          lineEnd={f.line_end}
        />
      ) : (
        <InfoNote>No code snippet available for this finding.</InfoNote>
      )}
      <div className="grid grid-cols-2 gap-2.5 mt-1">
        <EvidenceBlock label="File" value={`${f.file_path}:${f.line_start}`} />
        <EvidenceBlock label="Rule ID" value={f.rule_id || "—"} />
        <EvidenceBlock label="Detection Path" value={f.source_path} />
        <EvidenceBlock label="CWE" value={f.cwe || "—"} />
      </div>
    </div>
  );
}

function CodeSnippet({
  code,
  lineStart,
  lineEnd,
}: {
  code: string;
  lineStart: number;
  lineEnd: number;
}) {
  const lines = code.split("\n");
  return (
    <div className="bg-base border border-border-dim rounded-md font-mono text-xs overflow-auto max-h-[380px] leading-[1.5]">
      {lines.map((line, i) => {
        const lineNum = lineStart + i;
        const isHighlight = lineNum >= lineStart && lineNum <= (lineEnd || lineStart);
        return (
          <div
            key={i}
            className={`flex items-start px-3 min-h-[22px] leading-[22px] ${
              isHighlight ? "bg-red-500/10 border-l-2 border-red pl-[10px]" : ""
            }`}
          >
            <span className="text-faint w-9 shrink-0 select-none text-right pr-2">
              {lineNum}
            </span>
            <span
              className={`whitespace-pre-wrap break-all ${isHighlight ? "text-primary" : "text-muted"}`}
            >
              {line}
            </span>
          </div>
        );
      })}
    </div>
  );
}

function EvidenceBlock({ label, value }: { label: string; value: string }) {
  return (
    <div className="bg-base border border-border-dim rounded-md px-3 py-2.5">
      <div className="text-[10px] font-semibold uppercase tracking-wide text-faint mb-1">
        {label}
      </div>
      <div className="font-mono text-[11px] text-primary break-all">
        {value}
      </div>
    </div>
  );
}

function InfoNote({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex gap-2.5 bg-base border border-border-dim border-l-[3px] border-l-faint rounded-md px-3.5 py-3 text-xs text-muted">
      {children}
    </div>
  );
}

function SSVCTab({ f }: { f: EnrichedFinding }) {
  const ssvc = f.ssvc;
  return (
    <div>
      <div className="grid grid-cols-3 gap-2.5 mb-4">
        <SsvcCell label="Exploitation" value={ssvc?.exploitation} />
        <SsvcCell label="Automatable" value={ssvc?.automatable} />
        <SsvcCell label="Tech Impact" value={ssvc?.technical_impact} />
      </div>
      <div className="flex items-center gap-2.5">
        <span className="text-[11px] text-muted whitespace-nowrap font-medium">
          Confidence
        </span>
        <div className="flex-1 h-1.5 bg-border-dim rounded-full overflow-hidden">
          <div
            className={`h-full rounded-full bg-sev-${f.severity}`}
            style={{ width: `${Math.round(f.confidence * 100)}%` }}
          />
        </div>
        <span className="font-mono text-[11px] text-primary whitespace-nowrap">
          {f.confidence.toFixed(2)}
        </span>
      </div>
    </div>
  );
}

function SsvcCell({ label, value }: { label: string; value?: string | null }) {
  return (
    <div className="bg-base border border-border-dim rounded-md px-3 py-2.5 text-center">
      <div className="text-[10px] font-semibold uppercase tracking-wide text-faint mb-1">
        {label}
      </div>
      <div className="font-mono text-[13px] font-bold text-primary">
        {value || "—"}
      </div>
    </div>
  );
}

function PoeTab({ f }: { f: EnrichedFinding }) {
  const poe = f.poe!;
  return (
    <div className="grid grid-cols-2 gap-2.5">
      <EvidenceBlock label="Status" value={poe.status || "—"} />
      <EvidenceBlock
        label="Business Impact"
        value={poe.business_impact_tier || "—"}
      />
      {poe.exec_summary && (
        <div className="col-span-2 bg-base border border-border-dim rounded-md px-3 py-2.5">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-faint mb-1">
            Executive Summary
          </div>
          <div className="text-[12px] text-primary leading-relaxed">
            {poe.exec_summary}
          </div>
        </div>
      )}
    </div>
  );
}

function PatchTab({ f }: { f: EnrichedFinding }) {
  const lines = (f.patch || "").split("\n");
  return (
    <div>
      {f.patch_status === "malformed" && (
        <InfoNote>
          Patch is malformed — hunk headers could not be parsed.
        </InfoNote>
      )}
      <div className="mt-2.5 bg-border-dim rounded-t-md px-3.5 py-1.5 font-mono text-[11px] text-muted border border-border-dim border-b-0">
        {f.file_path}
      </div>
      <div className="bg-base border border-border-dim rounded-b-md font-mono text-xs overflow-auto leading-[1.5]">
        {lines.map((line, i) => {
          let cls = "";
          let sign = "";
          if (line.startsWith("+") && !line.startsWith("+++")) {
            cls = "bg-green-500/10 text-green";
            sign = "+";
          } else if (line.startsWith("-") && !line.startsWith("---")) {
            cls = "bg-red-500/10 text-red";
            sign = "-";
          } else if (line.startsWith("@@")) {
            cls = "text-blue italic";
            sign = "";
          }
          return (
            <div key={i} className={`flex min-h-[22px] leading-[22px] ${cls}`}>
              <span className="w-5 text-center shrink-0 font-bold">
                {sign}
              </span>
              <span className="flex-1 pr-3.5 whitespace-pre-wrap break-all">
                {line.replace(/^[+-]/, "")}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function shortenPath(path: string): string {
  const parts = path.split("/").filter(Boolean);
  if (parts.length <= 3) return path;
  return ".../" + parts.slice(-3).join("/");
}
