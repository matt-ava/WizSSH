import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { save as saveFileDialog } from "@tauri-apps/plugin-dialog";
import {
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Maximize2,
  Minimize2,
  RefreshCw,
  RotateCcw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from "lucide-react";

import {
  type AuditEvent,
  type AuditExportFormat,
  type AuditIntegrityReport,
  type AuditQueryFilter,
  type AuditStats,
  exportAuditFiltered,
  isTauriRuntime,
  queryAuditEvents,
  verifyAuditIntegrity,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { ENV_STYLES } from "@/components/shared/envStyles";

interface AuditDrawerProps {
  onRefresh: () => void;
}

type TimePreset = "1h" | "24h" | "7d" | "30d" | "all" | "custom";

const TIME_PRESETS: Array<{ id: TimePreset; label: string; hours?: number }> = [
  { id: "1h", label: "1h", hours: 1 },
  { id: "24h", label: "24h", hours: 24 },
  { id: "7d", label: "7d", hours: 24 * 7 },
  { id: "30d", label: "30d", hours: 24 * 30 },
  { id: "all", label: "All" },
  { id: "custom", label: "Custom" },
];

const EXPORT_OPTIONS: Array<{
  id: AuditExportFormat;
  label: string;
  ext: string;
  filterName: string;
}> = [
  { id: "csv", label: "CSV", ext: "csv", filterName: "CSV Spreadsheet" },
  { id: "jsonl", label: "JSONL (SIEM)", ext: "jsonl", filterName: "JSON Lines (SIEM)" },
  { id: "md", label: "Markdown Report", ext: "md", filterName: "Markdown Report" },
  { id: "sh", label: "Shell Script (.sh)", ext: "sh", filterName: "Shell Script" },
];

const EMPTY_STATS: AuditStats = {
  total_matched: 0,
  total_all: 0,
  ai_events: 0,
  human_events: 0,
  blocked_or_rejected: 0,
  prod_events: 0,
};

function formatFileStamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(
    d.getUTCHours()
  )}${pad(d.getUTCMinutes())}`;
}

export function AuditDrawer({ onRefresh }: AuditDrawerProps) {
  const { showAuditDrawer, toggleAuditDrawer, auditEvents } = useWorkspaceStore();

  const [heightPx, setHeightPx] = useState(290);
  const [maximized, setMaximized] = useState(false);

  // Filters
  const [timePreset, setTimePreset] = useState<TimePreset>("24h");
  const [customFrom, setCustomFrom] = useState("");
  const [customTo, setCustomTo] = useState("");
  const [hostFilter, setHostFilter] = useState("");
  const [envFilter, setEnvFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");

  // Query state
  const [rows, setRows] = useState<AuditEvent[]>([]);
  const [stats, setStats] = useState<AuditStats>(EMPTY_STATS);
  const [distinctHosts, setDistinctHosts] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Integrity & export state
  const [integrity, setIntegrity] = useState<AuditIntegrityReport | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [exportFormat, setExportFormat] = useState<AuditExportFormat>("csv");
  const [statusMsg, setStatusMsg] = useState<{ text: string; error?: boolean } | null>(null);

  const dragRef = useRef<{ startY: number; startH: number } | null>(null);
  const latestEventId = auditEvents[0]?.id ?? "";

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(searchInput.trim()), 200);
    return () => window.clearTimeout(t);
  }, [searchInput]);

  const activeFilter = useMemo<AuditQueryFilter>(() => {
    let fromIso: string | null = null;
    let toIso: string | null = null;
    const presetObj = TIME_PRESETS.find((p) => p.id === timePreset);
    if (presetObj?.hours) {
      fromIso = new Date(Date.now() - presetObj.hours * 3600_000).toISOString();
    } else if (timePreset === "custom") {
      fromIso = customFrom ? `${customFrom}T00:00:00Z` : null;
      toIso = customTo ? `${customTo}T23:59:59.999Z` : null;
    }

    return {
      from_iso: fromIso,
      to_iso: toIso,
      host_alias: hostFilter || null,
      environment: envFilter || null,
      actor_kind: actorFilter || null,
      decision_group: decisionFilter || null,
      search: debouncedSearch || null,
      limit: 500,
    };
  }, [
    timePreset,
    customFrom,
    customTo,
    hostFilter,
    envFilter,
    actorFilter,
    decisionFilter,
    debouncedSearch,
  ]);

  const hasActiveFilters = Boolean(
    timePreset !== "all" ||
      hostFilter ||
      envFilter ||
      actorFilter ||
      decisionFilter ||
      debouncedSearch
  );

  const showToast = useCallback((text: string, error = false) => {
    setStatusMsg({ text, error });
    window.setTimeout(() => {
      setStatusMsg((cur) => (cur?.text === text ? null : cur));
    }, 3200);
  }, []);

  const runQuery = useCallback(async () => {
    if (!isTauriRuntime()) {
      setRows(auditEvents);
      setStats({
        total_matched: auditEvents.length,
        total_all: auditEvents.length,
        ai_events: auditEvents.filter((e) => e.actor.kind === "mcp_client").length,
        human_events: auditEvents.filter((e) => e.actor.kind === "human").length,
        blocked_or_rejected: auditEvents.filter(
          (e) =>
            e.decision.includes("block") ||
            e.decision.includes("reject") ||
            e.decision.includes("timeout")
        ).length,
        prod_events: auditEvents.filter((e) => e.environment === "prod").length,
      });
      return;
    }
    setLoading(true);
    try {
      const res = await queryAuditEvents(activeFilter);
      setRows(res.events);
      setStats(res.stats);
      setDistinctHosts(res.distinct_hosts);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    } finally {
      setLoading(false);
    }
  }, [activeFilter, auditEvents, showToast]);

  const runVerifyChain = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setVerifying(true);
    try {
      const rep = await verifyAuditIntegrity();
      setIntegrity(rep);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    } finally {
      setVerifying(false);
    }
  }, [showToast]);

  useEffect(() => {
    if (!showAuditDrawer) return;
    void runQuery();
  }, [showAuditDrawer, activeFilter, latestEventId, runQuery]);

  useEffect(() => {
    if (!showAuditDrawer) return;
    void runVerifyChain();
  }, [showAuditDrawer, latestEventId, runVerifyChain]);

  // Vertical resize drag handlers
  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      const drag = dragRef.current;
      if (!drag) return;
      const delta = drag.startY - e.clientY;
      const maxH = Math.max(260, Math.round(window.innerHeight * 0.78));
      setMaximized(false);
      setHeightPx(Math.min(maxH, Math.max(180, drag.startH + delta)));
    };
    const onUp = () => {
      dragRef.current = null;
      document.body.style.userSelect = "";
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, []);

  if (!showAuditDrawer) return null;

  const handleCopyExport = async () => {
    try {
      const text = await exportAuditFiltered(exportFormat, {
        ...activeFilter,
        limit: 5000,
      });
      await navigator.clipboard.writeText(text);
      showToast(`Copied ${exportFormat.toUpperCase()} (${rows.length} rows)`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Export failed", true);
    }
  };

  const handleSaveExport = async () => {
    const meta =
      EXPORT_OPTIONS.find((o) => o.id === exportFormat) ?? EXPORT_OPTIONS[0];
    try {
      const defaultPath = `wizssh-audit-${formatFileStamp()}.${meta.ext}`;
      if (!isTauriRuntime()) {
        await handleCopyExport();
        return;
      }
      const chosen = await saveFileDialog({
        defaultPath,
        filters: [{ name: meta.filterName, extensions: [meta.ext] }],
      });
      if (!chosen) return;
      await exportAuditFiltered(
        exportFormat,
        { ...activeFilter, limit: 10_000 },
        chosen
      );
      showToast(`Saved ${meta.ext.toUpperCase()} report`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed to save file", true);
    }
  };

  const handleResetFilters = () => {
    setTimePreset("all");
    setCustomFrom("");
    setCustomTo("");
    setHostFilter("");
    setEnvFilter("");
    setActorFilter("");
    setDecisionFilter("");
    setSearchInput("");
  };

  return (
    <div
      style={{ height: maximized ? "72vh" : `${heightPx}px` }}
      className="flex shrink-0 flex-col border-t bg-surface select-text"
    >
      {/* Drag Resize Handle */}
      <div
        onMouseDown={(e) => {
          dragRef.current = { startY: e.clientY, startH: heightPx };
          document.body.style.userSelect = "none";
        }}
        title="Drag to resize Audit drawer"
        className="flex h-1.5 w-full cursor-ns-resize items-center justify-center bg-surface hover:bg-primary/20 transition-colors"
      >
        <div className="h-0.5 w-10 rounded-full bg-border" />
      </div>

      {/* Header & KPI Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-1 text-[11px] text-muted">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <ScrollText className="h-3.5 w-3.5 text-primary shrink-0" />
          <span className="font-semibold text-foreground">
            Audit Trail
          </span>
          <span className="rounded bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-foreground">
            {stats.total_matched}
            {stats.total_all !== stats.total_matched ? ` / ${stats.total_all}` : ""} events
          </span>

          {/* Quick KPI Pills */}
          <span className="hidden md:inline-flex items-center gap-1 rounded border border-purple-500/25 bg-purple-500/10 px-1.5 py-0.5 font-mono text-[10px] text-purple-300 tabular-nums">
            <Bot className="h-2.5 w-2.5" /> AI {stats.ai_events}
          </span>
          <span className="hidden md:inline-flex items-center gap-1 rounded border border-sky-500/25 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] text-sky-300 tabular-nums">
            <User className="h-2.5 w-2.5" /> Human {stats.human_events}
          </span>
          {stats.blocked_or_rejected > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-300 tabular-nums">
              Blocked/Rej {stats.blocked_or_rejected}
            </span>
          )}
          {stats.prod_events > 0 && (
            <span className="hidden lg:inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-300 tabular-nums">
              STRICT {stats.prod_events}
            </span>
          )}

          {/* Hash-Chain Integrity Status */}
          <button
            type="button"
            onClick={() => void runVerifyChain()}
            disabled={verifying}
            title={integrity?.message ?? "Verify SHA-256 tamper-evident hash chain"}
            className={cn(
              "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium cursor-pointer transition-colors",
              integrity === null
                ? "border-border text-muted hover:text-foreground"
                : integrity.valid
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                  : "border-rose-500/40 bg-rose-500/15 text-rose-300 hover:bg-rose-500/25"
            )}
          >
            {integrity && !integrity.valid ? (
              <ShieldAlert className="h-3 w-3" />
            ) : (
              <ShieldCheck className="h-3 w-3" />
            )}
            <span>
              {verifying
                ? "Verifying..."
                : integrity === null
                  ? "Verify Chain"
                  : integrity.valid
                    ? "Chain Verified"
                    : "Tampering Detected"}
            </span>
          </button>
        </div>

        {/* Export & Window Controls */}
        <div className="flex items-center gap-1.5 shrink-0">
          {statusMsg && (
            <span
              className={cn(
                "flex items-center gap-1 text-[10px] font-medium",
                statusMsg.error ? "text-rose-400" : "text-emerald-400"
              )}
            >
              {!statusMsg.error && <Check className="h-3 w-3" />}
              {statusMsg.text}
            </span>
          )}

          <select
            value={exportFormat}
            onChange={(e) => setExportFormat(e.target.value as AuditExportFormat)}
            aria-label="Export format"
            className="h-6 rounded border bg-surface-elevated px-1.5 text-[10px] text-foreground outline-none cursor-pointer"
          >
            {EXPORT_OPTIONS.map((opt) => (
              <option key={opt.id} value={opt.id}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => void handleSaveExport()}
            title="Save filtered audit log to file"
            className="flex h-6 items-center gap-1 rounded border bg-primary/10 border-primary/30 px-2 text-[10px] font-medium text-primary hover:bg-primary/20 cursor-pointer"
          >
            <Download className="h-3 w-3" /> Save
          </button>

          <button
            type="button"
            onClick={() => void handleCopyExport()}
            title="Copy filtered audit export to clipboard"
            className="flex h-6 items-center gap-1 rounded border px-1.5 text-[10px] hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <Copy className="h-3 w-3" /> Copy
          </button>

          <button
            type="button"
            onClick={() => {
              onRefresh();
              void runQuery();
              void runVerifyChain();
            }}
            title="Refresh & re-verify audit log"
            className="rounded p-1 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} />
          </button>

          <button
            type="button"
            onClick={() => setMaximized((v) => !v)}
            title={maximized ? "Restore drawer height" : "Expand drawer height"}
            className="rounded p-1 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            {maximized ? (
              <Minimize2 className="h-3 w-3" />
            ) : (
              <Maximize2 className="h-3 w-3" />
            )}
          </button>

          <button
            type="button"
            onClick={toggleAuditDrawer}
            title="Close Audit drawer"
            className="rounded p-1 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-1.5 border-b bg-surface-elevated/30 px-3 py-1 text-[10px]">
        {/* Time Presets */}
        <div className="flex items-center rounded border bg-surface p-0.5">
          {TIME_PRESETS.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => setTimePreset(p.id)}
              className={cn(
                "rounded px-1.5 py-0.5 font-mono transition-colors cursor-pointer",
                timePreset === p.id
                  ? "bg-primary/20 text-primary font-semibold"
                  : "text-muted hover:text-foreground"
              )}
            >
              {p.label}
            </button>
          ))}
        </div>

        {timePreset === "custom" && (
          <div className="flex items-center gap-1">
            <input
              type="date"
              value={customFrom}
              onChange={(e) => setCustomFrom(e.target.value)}
              aria-label="From date"
              className="h-6 rounded border bg-surface px-1.5 font-mono text-[10px] text-foreground outline-none"
            />
            <span className="text-muted">→</span>
            <input
              type="date"
              value={customTo}
              onChange={(e) => setCustomTo(e.target.value)}
              aria-label="To date"
              className="h-6 rounded border bg-surface px-1.5 font-mono text-[10px] text-foreground outline-none"
            />
          </div>
        )}

        <select
          value={hostFilter}
          onChange={(e) => setHostFilter(e.target.value)}
          aria-label="Filter by host"
          className="h-6 rounded border bg-surface px-1.5 text-[10px] text-foreground outline-none cursor-pointer"
        >
          <option value="">All hosts</option>
          {distinctHosts.map((h) => (
            <option key={h} value={h}>
              {h}
            </option>
          ))}
        </select>

        <select
          value={envFilter}
          onChange={(e) => setEnvFilter(e.target.value)}
          aria-label="Filter by profile"
          className="h-6 rounded border bg-surface px-1.5 text-[10px] text-foreground outline-none cursor-pointer"
        >
          <option value="">All profiles</option>
          <option value="dev">OPEN</option>
          <option value="staging">SCOPED</option>
          <option value="prod">STRICT</option>
          <option value="locked">HUMAN-ONLY</option>
        </select>

        <select
          value={actorFilter}
          onChange={(e) => setActorFilter(e.target.value)}
          aria-label="Filter by actor"
          className="h-6 rounded border bg-surface px-1.5 text-[10px] text-foreground outline-none cursor-pointer"
        >
          <option value="">All actors</option>
          <option value="ai">AI (MCP)</option>
          <option value="human">Human</option>
        </select>

        <select
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value)}
          aria-label="Filter by outcome"
          className="h-6 rounded border bg-surface px-1.5 text-[10px] text-foreground outline-none cursor-pointer"
        >
          <option value="">All outcomes</option>
          <option value="allowed">Allowed / Executed</option>
          <option value="blocked">Blocked (Policy / Secret)</option>
          <option value="rejected">Rejected / Timed out</option>
          <option value="failed">Non-zero Exit Code</option>
        </select>

        <div className="relative flex-1 min-w-[150px] max-w-xs">
          <Search className="pointer-events-none absolute left-2 top-1/2 h-3 w-3 -translate-y-1/2 text-muted" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Filter reason, command, path, decision..."
            className="h-6 w-full rounded border bg-surface pl-6 pr-2 text-[10px] text-foreground placeholder:text-muted/70 outline-none focus:border-primary/50"
          />
        </div>

        {hasActiveFilters && (
          <button
            type="button"
            onClick={handleResetFilters}
            className="flex h-6 items-center gap-1 rounded border px-1.5 text-[10px] text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <RotateCcw className="h-2.5 w-2.5" /> Reset
          </button>
        )}
      </div>

      {/* Event Table */}
      <div className="flex-1 overflow-y-auto divide-y divide-border/40 font-mono text-[11px]">
        {rows.length === 0 ? (
          <div className="p-6 text-center text-muted font-sans text-xs">
            {loading
              ? "Querying audit trail..."
              : "No audit events match the active filters."}
          </div>
        ) : (
          rows.map((ev) => {
            const isExpanded = expandedId === ev.id;
            const isBlockedOrRejected =
              ev.decision.includes("block") ||
              ev.decision.includes("reject") ||
              ev.decision.includes("timeout") ||
              ev.decision.includes("abort") ||
              (ev.exit_code !== null && ev.exit_code !== 0);
            const profileStyle = ENV_STYLES[ev.environment];
            const summaryText = ev.summary?.trim() ?? "";
            const hasRichSummary =
              summaryText.length > 0 && !/^\d+ms$/.test(summaryText);

            return (
              <div key={ev.id} className="hover:bg-surface-elevated/35">
                <div
                  role="button"
                  tabIndex={0}
                  onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setExpandedId(isExpanded ? null : ev.id);
                    }
                  }}
                  className="grid grid-cols-[14px_126px_66px_138px_98px_1fr_148px] items-center gap-2 px-3 py-1 cursor-pointer"
                >
                  <span className="text-muted">
                    {isExpanded ? (
                      <ChevronDown className="h-3 w-3" />
                    ) : (
                      <ChevronRight className="h-3 w-3" />
                    )}
                  </span>
                  <span className="text-muted tabular-nums truncate text-[10px]">
                    {new Date(ev.timestamp).toLocaleString()}
                  </span>
                  <span
                    className={cn(
                      "inline-flex items-center gap-1 text-[10px]",
                      ev.actor.kind === "mcp_client"
                        ? "text-purple-400"
                        : "text-sky-400"
                    )}
                  >
                    {ev.actor.kind === "mcp_client" ? (
                      <>
                        <Bot className="h-3 w-3 shrink-0" /> AI
                      </>
                    ) : (
                      <>
                        <User className="h-3 w-3 shrink-0" /> Human
                      </>
                    )}
                  </span>
                  <span
                    className="flex items-center gap-1.5 truncate"
                    title={`${ev.host_alias} (${profileStyle.label})`}
                  >
                    <span
                      className={cn(
                        "inline-block h-1.5 w-1.5 shrink-0 rounded-full",
                        profileStyle.dot
                      )}
                    />
                    <span className="truncate">{ev.host_alias}</span>
                    <span
                      className={cn(
                        "hidden xl:inline-block shrink-0 rounded border px-1 py-0 text-[9px] font-semibold leading-tight",
                        profileStyle.badge
                      )}
                    >
                      {profileStyle.label}
                    </span>
                  </span>
                  <span className="truncate text-muted">{ev.action}</span>
                  <div className="min-w-0 flex items-center gap-2">
                    {hasRichSummary ? (
                      <>
                        <span
                          className="truncate font-sans text-[11px] font-medium text-foreground"
                          title={summaryText}
                        >
                          {summaryText}
                        </span>
                        {ev.target && (
                          <span
                            className="hidden lg:inline-block max-w-[42%] shrink-0 truncate rounded bg-surface-elevated/80 px-1.5 py-0.5 font-mono text-[10px] text-muted"
                            title={ev.target}
                          >
                            {ev.target}
                          </span>
                        )}
                      </>
                    ) : (
                      <span
                        className="truncate text-foreground"
                        title={ev.target ?? undefined}
                      >
                        {ev.target ?? (summaryText || "—")}
                      </span>
                    )}
                  </div>
                  <span
                    className={cn(
                      "text-right truncate text-[10px]",
                      isBlockedOrRejected ? "text-rose-400" : "text-emerald-400"
                    )}
                    title={ev.decision}
                  >
                    {ev.decision}
                    {ev.exit_code !== null ? ` (${ev.exit_code})` : ""}
                  </span>
                </div>

                {isExpanded && (
                  <div className="border-t border-border/30 bg-surface-elevated/40 px-7 py-2 text-[10px] space-y-2">
                    {ev.summary && (
                      <div className="font-sans text-[11px]">
                        <span className="text-muted font-medium">Reason / Summary: </span>
                        <span className="break-words text-foreground">
                          {ev.summary}
                        </span>
                      </div>
                    )}
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0 flex-1">
                        <span className="text-muted block">Command / Target:</span>
                        <pre className="rounded border bg-background/80 px-2.5 py-1.5 font-mono text-[10px] text-foreground whitespace-pre-wrap break-all">
                          {ev.target ?? "—"}
                        </pre>
                      </div>
                      {ev.target && (
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard.writeText(ev.target ?? "");
                            showToast("Copied command / target");
                          }}
                          className="mt-4 rounded border px-1.5 py-0.5 text-[10px] text-muted hover:text-foreground hover:bg-surface cursor-pointer shrink-0"
                        >
                          Copy command
                        </button>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted">
                      <span className="inline-flex items-center gap-1">
                        Profile:{" "}
                        <span
                          className={cn(
                            "rounded border px-1 py-0 text-[9px] font-semibold",
                            profileStyle.badge
                          )}
                        >
                          {profileStyle.label}
                        </span>
                      </span>
                      <span>
                        Event ID: <span className="text-foreground">{ev.id}</span>
                      </span>
                      <span>
                        Session:{" "}
                        <span className="text-foreground">{ev.session_id}</span>
                      </span>
                      <span>
                        SHA-256:{" "}
                        <span className="text-foreground">
                          {ev.event_hash
                            ? `${ev.event_hash.slice(0, 16)}…`
                            : "legacy (pre-chain)"}
                        </span>
                      </span>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
