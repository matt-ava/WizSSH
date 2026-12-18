import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  Globe,
  HardDrive,
  KeyRound,
  Loader2,
  MemoryStick,
  Network,
  RefreshCw,
  RotateCw,
  ScrollText,
  Server,
  ServerCrash,
  Shield,
  ShieldAlert,
  Users,
  X,
} from "lucide-react";

import {
  getServiceLogs,
  getSystemHealth,
  setSudoPassword,
  type SessionSummary,
  type SystemHealthReport,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { formatBytes, formatMb } from "@/components/shared/envStyles";

interface ServerHealthViewProps {
  session: SessionSummary;
}

export function ServerHealthView({ session }: ServerHealthViewProps) {
  const { updateSession } = useWorkspaceStore();

  const [report, setReport] = useState<SystemHealthReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [procSort, setProcSort] = useState<"cpu" | "mem">("cpu");
  const [procFilter, setProcFilter] = useState("");
  const [serviceLogs, setServiceLogs] = useState<{
    unit: string;
    content: string;
    loading: boolean;
    needsSudo?: boolean;
  } | null>(null);
  const [journalSudoPw, setJournalSudoPw] = useState("");

  const healthSeqRef = useRef(0);
  const healthInFlightRef = useRef(false);
  const logsSeqRef = useRef(0);

  const loadHealth = useCallback(
    async (background = false) => {
      if (background && healthInFlightRef.current) return;
      const seq = ++healthSeqRef.current;
      healthInFlightRef.current = true;
      if (!background) setLoading(true);
      setError(null);
      try {
        const data = await getSystemHealth(session.session_id);
        if (seq === healthSeqRef.current) {
          setReport(data);
        }
      } catch (err) {
        if (seq === healthSeqRef.current) {
          setError(String(err));
        }
      } finally {
        healthInFlightRef.current = false;
        if (seq === healthSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [session.session_id]
  );

  useEffect(() => {
    void loadHealth(false);
  }, [loadHealth]);

  useEffect(() => {
    if (!autoRefresh) return;
    const t = setInterval(() => {
      void loadHealth(true);
    }, 10000);
    return () => clearInterval(t);
  }, [autoRefresh, loadHealth]);

  const openServiceLogs = async (unit: string, useSudo = false) => {
    const reqSeq = ++logsSeqRef.current;
    setServiceLogs({ unit, content: "", loading: true, needsSudo: false });
    try {
      const text = await getServiceLogs({
        sessionId: session.session_id,
        unit,
        lines: 120,
        useSudo,
      });
      if (reqSeq !== logsSeqRef.current) return;
      setServiceLogs({
        unit,
        content: text || "(no journal output)",
        loading: false,
        needsSudo: false,
      });
    } catch (err) {
      if (reqSeq !== logsSeqRef.current) return;
      const msg = String(err);
      const lower = msg.toLowerCase();
      const needsSudo =
        lower.includes("sudo password required") ||
        lower.includes("authentication failed") ||
        lower.includes("incorrect password") ||
        lower.includes("permission denied");
      setServiceLogs({
        unit,
        content: `Failed to read logs: ${msg}`,
        loading: false,
        needsSudo,
      });
    }
  };

  const unlockJournalSudo = async () => {
    if (!journalSudoPw || !serviceLogs) return;
    const unit = serviceLogs.unit;
    setServiceLogs((prev) => (prev ? { ...prev, loading: true } : null));
    try {
      const updated = await setSudoPassword(
        session.session_id,
        journalSudoPw,
        600
      );
      updateSession(updated);
      setJournalSudoPw("");
      await openServiceLogs(unit, true);
    } catch (err) {
      setServiceLogs((prev) =>
        prev
          ? {
              ...prev,
              content: `Sudo unlock failed: ${String(err)}`,
              loading: false,
              needsSudo: true,
            }
          : null
      );
    }
  };

  const sortedProcs = useMemo(() => {
    if (!report) return [];
    const q = procFilter.trim().toLowerCase();
    const list = report.top_processes.filter(
      (p) =>
        !q ||
        p.command.toLowerCase().includes(q) ||
        p.user.toLowerCase().includes(q) ||
        String(p.pid).includes(q)
    );
    return [...list].sort((a, b) => {
      // Surface suspicious processes near top when not explicitly filtered out
      const aSus = a.suspicious_reason ? 1 : 0;
      const bSus = b.suspicious_reason ? 1 : 0;
      if (aSus !== bSus) return bSus - aSus;
      return procSort === "cpu"
        ? b.cpu_pct - a.cpu_pct
        : b.mem_pct - a.mem_pct;
    });
  }, [report, procSort, procFilter]);

  const memPct =
    report && report.mem_total_mb > 0
      ? Math.round((report.mem_used_mb * 100) / report.mem_total_mb)
      : 0;
  const swapPct =
    report && report.swap_total_mb > 0
      ? Math.round((report.swap_used_mb * 100) / report.swap_total_mb)
      : 0;

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background overflow-hidden">
      {/* Toolbar */}
      <div className="flex h-9 shrink-0 items-center justify-between border-b bg-surface/70 px-4 text-xs">
        <div className="flex items-center gap-2 min-w-0">
          <Activity className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span className="font-semibold">System Health &amp; Triage</span>
          {report && (
            <span className="hidden md:inline truncate font-mono text-[11px] text-muted">
              · {report.os_name} · {report.kernel}
            </span>
          )}
          {report?.reboot_required && (
            <span
              className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/12 px-1.5 py-0.5 font-mono text-[10px] font-medium text-amber-700 dark:text-amber-300 shrink-0"
              title="/var/run/reboot-required or needs-restarting detected"
            >
              <RotateCw className="h-2.5 w-2.5" />
              Reboot Required
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {report && (
            <span className="hidden sm:inline font-mono text-[10px] text-muted tabular-nums">
              Updated {new Date(report.collected_at_epoch_ms).toLocaleTimeString()}
            </span>
          )}
          <button
            type="button"
            onClick={() => setAutoRefresh((v) => !v)}
            className={cn(
              "flex h-7 items-center rounded border px-2.5 font-mono text-[10px] cursor-pointer transition-colors",
              autoRefresh
                ? "border-emerald-500/50 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400"
                : "border-border text-muted hover:text-foreground"
            )}
            title="Auto-refresh every 10s while on Health tab"
          >
            {autoRefresh ? "● Auto 10s" : "Auto 10s"}
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadHealth(false)}
            className="flex h-7 items-center gap-1 rounded border bg-surface px-2.5 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} />
            Refresh
          </button>
        </div>
      </div>

      {/* Main Scrollable Content */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {error && (
          <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 font-mono text-xs text-rose-700 dark:text-rose-400">
            {error}
          </div>
        )}

        {loading && !report ? (
          <div className="flex h-48 items-center justify-center gap-2 text-xs text-muted">
            <Loader2 className="h-4 w-4 animate-spin text-primary" />
            <span>Running non-destructive system triage probe...</span>
          </div>
        ) : report ? (
          <>
            {/* Alerts / Anomalies Banner */}
            {report.alerts.length === 0 ? (
              <div className="flex items-center gap-2.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-800 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <div>
                  <span className="font-semibold">No critical issues detected</span>{" "}
                  <span className="text-emerald-700/85 dark:text-emerald-200/80">
                    — Load, CPU iowait, memory, disk/inodes, NTP, systemd units, and process checks look normal.
                  </span>
                </div>
              </div>
            ) : (
              <div className="space-y-1.5">
                {report.alerts.map((al, i) => (
                  <div
                    key={`${al.category}-${i}`}
                    className={cn(
                      "flex items-start gap-2.5 rounded-lg border px-3.5 py-2 text-xs",
                      al.severity === "critical"
                        ? "border-rose-500/50 bg-rose-500/10 text-rose-800 dark:text-rose-200"
                        : "border-amber-500/45 bg-amber-500/10 text-amber-800 dark:text-amber-200"
                    )}
                  >
                    {al.severity === "critical" ? (
                      <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="font-semibold">
                        <span className="mr-1.5 rounded bg-black/10 dark:bg-black/25 px-1 py-0.5 font-mono text-[10px] uppercase">
                          {al.category}
                        </span>
                        {al.title}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] opacity-85 break-words">
                        {al.detail}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* VM & Host Identity Strip (sysadmin essential triage context) */}
            <div className="grid grid-cols-2 gap-2 rounded-lg border bg-surface/60 px-3.5 py-2.5 text-[11px] md:grid-cols-3 xl:grid-cols-6">
              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[10px] text-muted">
                  <Server className="h-3 w-3 shrink-0" />
                  <span>Platform / Virt</span>
                </div>
                <div className="mt-0.5 truncate font-mono font-medium text-foreground">
                  {report.virtualization || "unknown"}
                </div>
              </div>

              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[10px] text-muted">
                  <Cpu className="h-3 w-3 shrink-0" />
                  <span>CPU Model</span>
                </div>
                <div
                  className="mt-0.5 truncate font-mono text-foreground"
                  title={report.cpu_model}
                >
                  {report.cpu_model || `${report.cpu_cores} vCPU`}
                </div>
              </div>

              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[10px] text-muted">
                  <Globe className="h-3 w-3 shrink-0" />
                  <span>Host IP(s)</span>
                </div>
                <div
                  className="mt-0.5 truncate font-mono text-foreground tabular-nums"
                  title={report.ip_addresses.join(", ")}
                >
                  {report.ip_addresses.length > 0
                    ? report.ip_addresses.join(", ")
                    : "—"}
                </div>
              </div>

              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[10px] text-muted">
                  <Clock className="h-3 w-3 shrink-0" />
                  <span>Timezone &amp; NTP</span>
                </div>
                <div className="mt-0.5 flex items-center gap-1.5 font-mono truncate">
                  <span className="truncate text-foreground">
                    {report.timezone || "unknown"}
                  </span>
                  {report.ntp_synced !== null && (
                    <span
                      className={cn(
                        "shrink-0 rounded px-1 py-0.2 text-[9px] font-semibold",
                        report.ntp_synced
                          ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                          : "bg-amber-500/15 text-amber-700 dark:text-amber-300"
                      )}
                    >
                      {report.ntp_synced ? "NTP OK" : "UNSYNCED"}
                    </span>
                  )}
                </div>
              </div>

              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[10px] text-muted">
                  <Shield className="h-3 w-3 shrink-0" />
                  <span>Firewall</span>
                </div>
                <div className="mt-0.5 truncate font-mono">
                  <span
                    className={cn(
                      report.firewall_status.toLowerCase().includes("active") &&
                        !report.firewall_status.toLowerCase().includes("inactive")
                        ? "text-emerald-700 dark:text-emerald-400"
                        : report.firewall_status.toLowerCase().includes("inactive") ||
                            report.firewall_status.toLowerCase().includes("none")
                          ? "text-amber-700 dark:text-amber-300"
                          : "text-muted"
                    )}
                    title={report.firewall_status}
                  >
                    {report.firewall_status || "unknown"}
                  </span>
                </div>
              </div>

              <div className="min-w-0">
                <div className="flex items-center gap-1 text-[10px] text-muted">
                  <RotateCw className="h-3 w-3 shrink-0" />
                  <span>Kernel / Reboot</span>
                </div>
                <div className="mt-0.5 truncate font-mono">
                  {report.reboot_required ? (
                    <span className="font-semibold text-amber-700 dark:text-amber-300">
                      Reboot pending
                    </span>
                  ) : (
                    <span className="text-emerald-700 dark:text-emerald-400">
                      Clean
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* 4 KPI Cards */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
              {/* CPU, I/O Wait & Load */}
              <div className="rounded-lg border bg-surface p-3 space-y-2">
                <div className="flex items-center justify-between text-xs text-muted">
                  <span className="flex items-center gap-1.5 font-medium text-foreground">
                    <Cpu className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    CPU &amp; Load
                  </span>
                  <span className="font-mono text-[11px]">
                    {report.cpu_cores} core{report.cpu_cores > 1 ? "s" : ""}
                  </span>
                </div>
                <div className="flex items-baseline justify-between font-mono">
                  <span className="text-lg font-semibold tabular-nums">
                    {report.cpu_usage_pct !== null
                      ? `${report.cpu_usage_pct.toFixed(1)}%`
                      : `${report.load_1m.toFixed(2)} load`}
                  </span>
                  <span className="text-[11px] text-muted tabular-nums">
                    {report.load_1m.toFixed(2)} / {report.load_5m.toFixed(2)} /{" "}
                    {report.load_15m.toFixed(2)}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-background">
                  <div
                    style={{
                      width: `${Math.min(
                        100,
                        Math.round(
                          report.cpu_usage_pct ??
                            (report.load_1m / Math.max(1, report.cpu_cores)) * 100
                        )
                      )}%`,
                    }}
                    className={cn(
                      "h-full transition-all",
                      report.load_1m > report.cpu_cores ? "bg-amber-400" : "bg-sky-500 dark:bg-sky-400"
                    )}
                  />
                </div>
                <div className="flex items-center justify-between font-mono text-[10px] text-muted tabular-nums">
                  <span>Disk I/O Wait</span>
                  <span
                    className={cn(
                      report.iowait_pct !== null && report.iowait_pct >= 20
                        ? "font-semibold text-amber-700 dark:text-amber-300"
                        : ""
                    )}
                  >
                    {report.iowait_pct !== null
                      ? `${report.iowait_pct.toFixed(1)}%`
                      : "—"}
                  </span>
                </div>
              </div>

              {/* Memory & Swap */}
              <div className="rounded-lg border bg-surface p-3 space-y-2">
                <div className="flex items-center justify-between text-xs text-muted">
                  <span className="flex items-center gap-1.5 font-medium text-foreground">
                    <MemoryStick className="h-3.5 w-3.5 text-ai" />
                    Memory &amp; Swap
                  </span>
                  <span className="font-mono text-[11px] tabular-nums">{memPct}%</span>
                </div>
                <div className="flex items-baseline justify-between font-mono">
                  <span className="text-lg font-semibold tabular-nums">
                    {formatMb(report.mem_used_mb)}
                  </span>
                  <span className="text-[11px] text-muted tabular-nums">
                    of {formatMb(report.mem_total_mb)}
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-background">
                  <div
                    style={{ width: `${Math.min(100, memPct)}%` }}
                    className={cn(
                      "h-full transition-all",
                      memPct >= 95
                        ? "bg-rose-500"
                        : memPct >= 85
                          ? "bg-amber-400"
                          : "bg-indigo-500 dark:bg-indigo-400"
                    )}
                  />
                </div>
                <div className="flex items-center justify-between font-mono text-[10px] text-muted tabular-nums">
                  <span>Swap</span>
                  <span>
                    {report.swap_total_mb > 0
                      ? `${formatMb(report.swap_used_mb)} / ${formatMb(report.swap_total_mb)} (${swapPct}%)`
                      : "None"}
                  </span>
                </div>
              </div>

              {/* Disks & Inodes */}
              <div className="rounded-lg border bg-surface p-3 space-y-2">
                <div className="flex items-center justify-between text-xs text-muted">
                  <span className="flex items-center gap-1.5 font-medium text-foreground">
                    <HardDrive className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                    Disks &amp; Inodes
                  </span>
                  <span className="font-mono text-[11px]">
                    {report.mounts.length} mount{report.mounts.length === 1 ? "" : "s"}
                  </span>
                </div>
                <div className="max-h-24 overflow-y-auto space-y-1.5 pr-1">
                  {report.mounts.length === 0 ? (
                    <div className="text-[11px] text-muted">No mount data.</div>
                  ) : (
                    report.mounts.map((m) => (
                      <div key={m.mount} className="space-y-0.5">
                        <div className="flex items-center justify-between font-mono text-[10px]">
                          <span className="truncate font-medium text-foreground">
                            {m.mount}
                          </span>
                          <span className="tabular-nums text-muted shrink-0">
                            {m.used_pct}%
                            {m.inode_pct !== null ? ` · i:${m.inode_pct}%` : ""}
                            {" · "}
                            {formatBytes(m.avail_kb * 1024)} free
                          </span>
                        </div>
                        <div className="h-1 w-full overflow-hidden rounded-full bg-background">
                          <div
                            style={{ width: `${Math.min(100, m.used_pct)}%` }}
                            className={cn(
                              "h-full",
                              m.used_pct >= 95
                                ? "bg-rose-500"
                                : m.used_pct >= 85
                                  ? "bg-amber-400"
                                  : "bg-emerald-500 dark:bg-emerald-400"
                            )}
                          />
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Runtime & Safety */}
              <div className="rounded-lg border bg-surface p-3 space-y-2">
                <div className="flex items-center justify-between text-xs text-muted">
                  <span className="flex items-center gap-1.5 font-medium text-foreground">
                    <Users className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
                    Runtime &amp; Safety
                  </span>
                </div>
                <div className="space-y-1 font-mono text-[11px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-muted">Uptime</span>
                    <span className="truncate text-foreground">{report.uptime}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted">Sessions</span>
                    <span className="tabular-nums">{report.logged_in_users} user(s)</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted">Zombies</span>
                    <span
                      className={cn(
                        "tabular-nums",
                        report.zombie_count > 0
                          ? "text-amber-700 dark:text-amber-400 font-semibold"
                          : ""
                      )}
                    >
                      {report.zombie_count}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-muted">OOM (24h/dmesg)</span>
                    <span
                      className={cn(
                        "tabular-nums",
                        report.oom_events_recent > 0
                          ? "text-rose-700 dark:text-rose-400 font-semibold"
                          : ""
                      )}
                    >
                      {report.oom_events_recent}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* 2-Column Lower Operational Tables */}
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.35fr_1fr]">
              {/* Top & Suspicious Processes */}
              <div className="flex flex-col rounded-lg border bg-surface overflow-hidden">
                <div className="flex items-center justify-between gap-2 border-b px-3 py-2 text-xs">
                  <span className="font-semibold">
                    Top Processes ({sortedProcs.length})
                  </span>
                  <div className="flex items-center gap-1.5">
                    <input
                      value={procFilter}
                      onChange={(e) => setProcFilter(e.target.value)}
                      placeholder="Filter PID / cmd..."
                      className="w-32 rounded border bg-background px-2 py-0.5 font-mono text-[11px] outline-none focus:border-primary"
                    />
                    <button
                      type="button"
                      onClick={() => setProcSort("cpu")}
                      className={cn(
                        "rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer",
                        procSort === "cpu"
                          ? "border-primary bg-primary/15 text-primary"
                          : "text-muted hover:text-foreground"
                      )}
                    >
                      %CPU
                    </button>
                    <button
                      type="button"
                      onClick={() => setProcSort("mem")}
                      className={cn(
                        "rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer",
                        procSort === "mem"
                          ? "border-primary bg-primary/15 text-primary"
                          : "text-muted hover:text-foreground"
                      )}
                    >
                      %MEM
                    </button>
                  </div>
                </div>

                <div className="max-h-80 overflow-y-auto divide-y divide-border/40 font-mono text-[11px]">
                  <div className="grid grid-cols-[54px_76px_54px_54px_46px_1fr] gap-2 bg-surface-elevated/40 px-3 py-1 text-[10px] text-muted">
                    <span>PID</span>
                    <span>USER</span>
                    <span className="text-right">CPU</span>
                    <span className="text-right">MEM</span>
                    <span>STAT</span>
                    <span>COMMAND</span>
                  </div>
                  {sortedProcs.map((p) => (
                    <div
                      key={p.pid}
                      className={cn(
                        "grid grid-cols-[54px_76px_54px_54px_46px_1fr] items-center gap-2 px-3 py-1",
                        p.suspicious_reason &&
                          "bg-rose-500/10 text-rose-800 dark:text-rose-200"
                      )}
                      title={p.suspicious_reason ?? p.command}
                    >
                      <span className="tabular-nums text-muted">{p.pid}</span>
                      <span className="truncate">{p.user}</span>
                      <span
                        className={cn(
                          "text-right tabular-nums",
                          p.cpu_pct >= 85 &&
                            "text-amber-700 dark:text-amber-400 font-semibold"
                        )}
                      >
                        {p.cpu_pct.toFixed(1)}
                      </span>
                      <span className="text-right tabular-nums">
                        {p.mem_pct.toFixed(1)}
                      </span>
                      <span className="truncate text-muted">{p.state}</span>
                      <span className="flex items-center gap-1.5 min-w-0">
                        {p.suspicious_reason && (
                          <span className="shrink-0 rounded bg-rose-500/20 px-1 py-0.5 text-[9px] font-semibold text-rose-700 dark:text-rose-300">
                            {p.state.startsWith("Z") ? "ZOMBIE" : "SUSPECT"}
                          </span>
                        )}
                        <span className="truncate">{p.command}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Right Column: Failed Services + Listening Ports */}
              <div className="space-y-4">
                {/* Failed Systemd Services */}
                <div className="rounded-lg border bg-surface overflow-hidden">
                  <div className="flex items-center justify-between border-b px-3 py-2 text-xs">
                    <span className="flex items-center gap-1.5 font-semibold">
                      <ServerCrash
                        className={cn(
                          "h-3.5 w-3.5",
                          report.failed_services.length > 0
                            ? "text-rose-600 dark:text-rose-400"
                            : "text-emerald-600 dark:text-emerald-400"
                        )}
                      />
                      Failed Systemd Services ({report.failed_services.length})
                    </span>
                  </div>
                  {report.failed_services.length === 0 ? (
                    <div className="px-3 py-3 text-[11px] text-muted">
                      No failed systemd units.
                    </div>
                  ) : (
                    <div className="max-h-36 overflow-y-auto divide-y divide-border/40 text-xs">
                      {report.failed_services.map((svc) => (
                        <div
                          key={svc.unit}
                          className="flex items-center justify-between gap-2 px-3 py-1.5"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-[11px] font-medium text-rose-700 dark:text-rose-300 truncate">
                              {svc.unit}
                            </div>
                            {svc.description && (
                              <div className="text-[10px] text-muted truncate">
                                {svc.description}
                              </div>
                            )}
                          </div>
                          <button
                            type="button"
                            onClick={() => void openServiceLogs(svc.unit)}
                            className="flex shrink-0 items-center gap-1 rounded border px-2 py-0.5 text-[10px] text-foreground hover:bg-surface-elevated cursor-pointer"
                          >
                            <ScrollText className="h-3 w-3 text-sky-600 dark:text-sky-400" />
                            Journal
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Listening Ports */}
                <div className="rounded-lg border bg-surface overflow-hidden">
                  <div className="flex items-center justify-between border-b px-3 py-2 text-xs">
                    <span className="flex items-center gap-1.5 font-semibold">
                      <Network className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                      Listening Sockets ({report.listening_ports.length})
                    </span>
                    <span className="text-[10px] text-muted">ss -tulpn</span>
                  </div>
                  <div className="max-h-52 overflow-y-auto divide-y divide-border/40 font-mono text-[11px]">
                    {report.listening_ports.length === 0 ? (
                      <div className="px-3 py-3 text-muted">
                        No listening sockets reported (or ss/netstat unavailable).
                      </div>
                    ) : (
                      report.listening_ports.map((lp, idx) => (
                        <div
                          key={`${lp.proto}-${lp.local_addr}-${lp.port}-${idx}`}
                          className="grid grid-cols-[54px_1fr_1fr] items-center gap-2 px-3 py-1"
                        >
                          <span className="text-muted uppercase">{lp.proto}</span>
                          <span className="flex items-center gap-1 min-w-0">
                            {lp.exposed_all && (
                              <span
                                className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500 dark:bg-amber-400"
                                title="Exposed on all interfaces (0.0.0.0 / ::)"
                              />
                            )}
                            <span className="truncate tabular-nums">
                              {lp.local_addr}:{lp.port}
                            </span>
                          </span>
                          <span className="truncate text-muted text-[10px]">
                            {lp.process || "—"}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Inline journalctl Modal/Strip for Failed Service */}
            {serviceLogs && (
              <div className="rounded-lg border bg-surface overflow-hidden">
                <div className="flex items-center justify-between border-b px-3 py-2 text-xs">
                  <span className="font-mono font-semibold">
                    journalctl -u {serviceLogs.unit} -n 120
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void openServiceLogs(serviceLogs.unit, true)}
                      className="rounded border px-2 py-0.5 text-[10px] text-amber-700 dark:text-amber-300 hover:bg-surface-elevated cursor-pointer"
                    >
                      Retry with sudo
                    </button>
                    <button
                      type="button"
                      onClick={() => setServiceLogs(null)}
                      className="rounded p-0.5 text-muted hover:text-foreground cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                {serviceLogs.needsSudo && (
                  <div className="flex flex-wrap items-center gap-2 border-b bg-amber-500/10 px-3 py-2 text-xs">
                    <KeyRound className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                    <span className="text-amber-800 dark:text-amber-200">
                      Enter sudo password for{" "}
                      <code className="font-mono">{session.user}</code>:
                    </span>
                    <input
                      type="password"
                      value={journalSudoPw}
                      onChange={(e) => setJournalSudoPw(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void unlockJournalSudo();
                      }}
                      placeholder={`password for ${session.user}`}
                      className="w-44 rounded border bg-background px-2 py-1 font-mono text-xs outline-none focus:border-primary"
                    />
                    <button
                      type="button"
                      onClick={() => void unlockJournalSudo()}
                      className="rounded bg-amber-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-amber-500 cursor-pointer"
                    >
                      Unlock &amp; Read
                    </button>
                  </div>
                )}
                <pre className="max-h-56 overflow-auto bg-background p-3 font-mono text-[11px] leading-relaxed select-text whitespace-pre-wrap">
                  {serviceLogs.loading ? "Loading journalctl..." : serviceLogs.content}
                </pre>
              </div>
            )}
          </>
        ) : null}
      </div>
    </div>
  );
}
