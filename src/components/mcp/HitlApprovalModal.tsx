import { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  Edit3,
  FileDiff,
  Info,
  PlusCircle,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  X,
  Zap,
} from "lucide-react";

import {
  addFastAutoApproveRule,
  type AutoApproveScope,
  resolveHitlApproval,
  setAutoApprove,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { ENV_STYLES } from "@/components/shared/envStyles";

const HITL_TIMEOUT_SECS = 300;

export function HitlApprovalModal() {
  const {
    hitlQueue,
    sessions,
    presets,
    setPresets,
    setShowPolicyModal,
    shiftHitlRequest,
    updateSession,
  } = useWorkspaceStore();
  const active = hitlQueue[0] ?? null;
  const activeSession = active
    ? sessions.find((s) => s.session_id === active.request.session_id) ?? null
    : null;

  const [rejectReason, setRejectReason] = useState("");
  const [editing, setEditing] = useState(false);
  const [editedText, setEditedText] = useState("");
  const [remainingSecs, setRemainingSecs] = useState(HITL_TIMEOUT_SECS);
  const [showAutoMenu, setShowAutoMenu] = useState(false);
  const [autoScope, setAutoScope] = useState<AutoApproveScope>("files_only");
  const [busyAuto, setBusyAuto] = useState(false);
  const autoMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!active) return;
    setRejectReason("");
    setEditing(false);
    setShowAutoMenu(false);
    setBusyAuto(false);
    const liveSess =
      useWorkspaceStore
        .getState()
        .sessions.find((s) => s.session_id === active.request.session_id) ?? null;
    if (active.request.payload.kind === "command_exec") {
      setEditedText(active.request.payload.command);
      // If `files_and_commands` (Safe Cmds) is already active and this command still needed HITL,
      // pre-select `full_dev` so upgrading takes 1 click; if `full_dev` is already active, keep it.
      setAutoScope(
        liveSess?.auto_approve_active &&
          (liveSess.auto_approve_scope === "full_dev" ||
            liveSess.auto_approve_scope === "files_and_commands")
          ? "full_dev"
          : "files_and_commands"
      );
    } else {
      setEditedText(active.request.payload.proposed_content);
      // Preserve active scope if already on; otherwise default to `files_only`
      setAutoScope(
        liveSess?.auto_approve_active && liveSess.auto_approve_scope
          ? liveSess.auto_approve_scope
          : "files_only"
      );
    }

    const computeRemaining = () => {
      const createdMs = Date.parse(active.request.created_at);
      if (Number.isNaN(createdMs)) return HITL_TIMEOUT_SECS;
      const elapsed = Math.floor((Date.now() - createdMs) / 1000);
      return Math.max(0, HITL_TIMEOUT_SECS - elapsed);
    };
    setRemainingSecs(computeRemaining());
    const timer = setInterval(() => {
      setRemainingSecs(computeRemaining());
    }, 1000);
    return () => clearInterval(timer);
  }, [active]);

  useEffect(() => {
    if (!showAutoMenu) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        autoMenuRef.current &&
        !autoMenuRef.current.contains(e.target as Node)
      ) {
        setShowAutoMenu(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    return () => window.removeEventListener("mousedown", onPointerDown);
  }, [showAutoMenu]);

  const handleApprove = useCallback(async () => {
    if (!active) return;
    await resolveHitlApproval(
      active.request.id,
      editing
        ? { status: "approved_with_edits", modified_value: editedText }
        : { status: "approved" }
    );
    shiftHitlRequest(active.request.id);
  }, [active, editing, editedText, shiftHitlRequest]);

  const handleApproveAndAuto = useCallback(
    async (minutes: number | null, overrideScope?: AutoApproveScope) => {
      if (!active || busyAuto) return;
      setBusyAuto(true);
      try {
        const updated = await setAutoApprove(
          active.request.session_id,
          true,
          overrideScope ?? autoScope,
          minutes
        );
        updateSession(updated);
      } catch {
        // Even if enabling auto-approve fails, still honor the explicit approval click
      }
      await resolveHitlApproval(
        active.request.id,
        editing
          ? { status: "approved_with_edits", modified_value: editedText }
          : { status: "approved" }
      );
      setShowAutoMenu(false);
      setBusyAuto(false);
      shiftHitlRequest(active.request.id);
    },
    [active, autoScope, busyAuto, editing, editedText, shiftHitlRequest, updateSession]
  );

  const handleTurnOffAuto = useCallback(async () => {
    if (!active || busyAuto) return;
    setBusyAuto(true);
    try {
      const updated = await setAutoApprove(active.request.session_id, false);
      updateSession(updated);
    } catch {
      // ignore
    } finally {
      setShowAutoMenu(false);
      setBusyAuto(false);
    }
  }, [active, busyAuto, updateSession]);

  const handleApproveAndAllowRule = useCallback(
    async (rule: string) => {
      if (!active || busyAuto) return;
      setBusyAuto(true);
      try {
        const updatedProfile = await addFastAutoApproveRule(rule);
        setPresets(
          presets.map((p) => (p.id === updatedProfile.id ? updatedProfile : p))
        );
      } catch {
        // Still honor approval if saving rule fails
      }
      await resolveHitlApproval(
        active.request.id,
        editing
          ? { status: "approved_with_edits", modified_value: editedText }
          : { status: "approved" }
      );
      setBusyAuto(false);
      shiftHitlRequest(active.request.id);
    },
    [active, busyAuto, editing, editedText, presets, setPresets, shiftHitlRequest]
  );

  const handleReject = useCallback(async () => {
    if (!active) return;
    await resolveHitlApproval(active.request.id, {
      status: "rejected",
      reason: rejectReason.trim() || "Rejected by human operator",
    });
    shiftHitlRequest(active.request.id);
  }, [active, rejectReason, shiftHitlRequest]);

  useEffect(() => {
    if (!active) return;
    const onKey = (e: KeyboardEvent) => {
      if (useWorkspaceStore.getState().showPolicyModal) return;
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        void handleApprove();
      } else if (e.key === "Escape") {
        const tag = document.activeElement?.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA") return;
        e.preventDefault();
        void handleReject();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [active, handleApprove, handleReject]);

  if (!active) return null;

  const { request, diff } = active;
  const envStyle = ENV_STYLES[request.environment];
  const sessionAutoActive = Boolean(activeSession?.auto_approve_active);
  const sessionAutoScope = activeSession?.auto_approve_scope ?? null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-[2px] p-4">
      <div
        className={cn(
          "flex max-h-[85vh] w-full max-w-3xl flex-col rounded-lg border bg-surface shadow-2xl",
          envStyle.ring
        )}
      >
        {/* Top Colored Risk Banner */}
        <div className={cn("h-1 w-full rounded-t-lg", envStyle.glow)} />
        <div
          className={cn(
            "flex items-center justify-between border-b px-4 py-3",
            envStyle.tabTint
          )}
        >
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            <span className="text-sm font-semibold">
              AI Action Requires Human Approval
            </span>
            <span
              className={cn(
                "rounded border px-1.5 py-0.5 text-[10px] font-semibold",
                envStyle.badge
              )}
            >
              {envStyle.label} · {request.host_alias}
            </span>
          </div>
          <span className="font-mono text-[11px] text-muted tabular-nums">
            {request.client_name} ·{" "}
            <span className={remainingSecs <= 30 ? "text-rose-400" : ""}>
              {Math.floor(remainingSecs / 60)}:
              {String(remainingSecs % 60).padStart(2, "0")}
            </span>
            {hitlQueue.length > 1 ? ` (+${hitlQueue.length - 1} queued)` : ""}
          </span>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-3 text-xs">
          <div className="rounded-md border bg-surface-elevated/50 px-3 py-2">
            <span className="text-[10px] uppercase tracking-wider text-muted block mb-0.5">
              AI Stated Reason
            </span>
            <p className="text-foreground">{request.reason}</p>
          </div>

          {request.payload.kind === "command_exec" ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-muted">
                <span className="flex items-center gap-1.5 font-medium text-foreground">
                  <Terminal className="h-3.5 w-3.5 text-amber-400" />
                  Remote Command ({request.payload.cwd})
                  {request.payload.use_sudo && (
                    <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-400 font-mono">
                      sudo
                    </span>
                  )}
                </span>
                <button
                  type="button"
                  onClick={() => setEditing(!editing)}
                  className="flex items-center gap-1 text-[11px] text-primary hover:underline cursor-pointer"
                >
                  <Edit3 className="h-3 w-3" />
                  {editing ? "Preview" : "Edit before run"}
                </button>
              </div>
              {editing ? (
                <textarea
                  value={editedText}
                  onChange={(e) => setEditedText(e.target.value)}
                  rows={3}
                  className="w-full rounded-md border bg-background p-2.5 font-mono text-xs text-foreground outline-none focus:border-primary"
                />
              ) : (
                <pre className="rounded-md border bg-background p-3 font-mono text-xs text-amber-300 overflow-x-auto">
                  {request.payload.command}
                </pre>
              )}
              {request.payload.auto_approve_bypass_reason && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-start gap-2 text-[11px] text-amber-200">
                    <Info className="h-3.5 w-3.5 text-amber-400 shrink-0 mt-0.5" />
                    <span>
                      <strong className="text-amber-300">
                        Auto-Approve (
                        {sessionAutoScope === "full_dev"
                          ? "Full Dev"
                          : "Safe Cmds"}
                        ) is ON
                      </strong>{" "}
                      — confirmation required:{" "}
                      <code className="text-amber-100">
                        {request.payload.auto_approve_bypass_reason}
                      </code>
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {request.payload.suggested_allow_rule && (
                      <button
                        type="button"
                        disabled={busyAuto}
                        onClick={() =>
                          void handleApproveAndAllowRule(
                            request.payload.kind === "command_exec" &&
                              request.payload.suggested_allow_rule
                              ? request.payload.suggested_allow_rule
                              : ""
                          )
                        }
                        className="flex items-center gap-1 rounded border border-emerald-500/50 bg-emerald-500/15 px-2 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/25 cursor-pointer disabled:opacity-50"
                        title={`Add "${request.payload.suggested_allow_rule}" to OPEN fast_auto_approve_allow and approve this command`}
                      >
                        <PlusCircle className="h-3 w-3" />
                        Approve &amp; Allow{" "}
                        <code>{request.payload.suggested_allow_rule}</code>
                      </button>
                    )}
                    {sessionAutoScope !== "full_dev" &&
                      !request.payload.use_sudo &&
                      (!request.payload.env ||
                        request.payload.env.length === 0) && (
                        <button
                          type="button"
                          disabled={busyAuto}
                          onClick={() =>
                            void handleApproveAndAuto(null, "full_dev")
                          }
                          className="flex items-center gap-1 rounded border border-orange-500/60 bg-orange-500/20 px-2 py-1 text-[11px] font-medium text-orange-200 hover:bg-orange-500/30 cursor-pointer disabled:opacity-50"
                          title="Approve now and switch this OPEN session to Full Dev Auto-Approve (runs all non-hard_block, non-sudo commands automatically; Secret Shield stays protected)"
                        >
                          <Zap className="h-3 w-3" />
                          Approve &amp; Full Dev (Session)
                        </button>
                      )}
                    <button
                      type="button"
                      onClick={() => setShowPolicyModal(true, "dev")}
                      className="rounded border border-amber-500/40 bg-background/60 px-2 py-1 text-[10.5px] text-amber-300 hover:bg-amber-500/20 cursor-pointer"
                    >
                      Edit Allowlist…
                    </button>
                  </div>
                </div>
              )}
              {request.payload.env && request.payload.env.length > 0 && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2.5 space-y-1.5">
                  <span className="text-[10px] font-semibold uppercase tracking-wider text-amber-300 block">
                    Injected Environment Variables ({request.payload.env.length})
                  </span>
                  <div className="space-y-1 font-mono text-[11px] text-amber-200 overflow-x-auto">
                    {request.payload.env.map(([k, v]) => (
                      <div key={k} className="whitespace-pre-wrap break-all">
                        <span className="text-amber-400">export</span> {k}=
                        {JSON.stringify(v)}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-mono text-foreground">
                  <FileDiff className="h-3.5 w-3.5 text-primary" />
                  {request.payload.path}
                  {request.payload.use_sudo && (
                    <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] text-rose-400">
                      sudo tee
                    </span>
                  )}
                </span>
                {diff && (
                  <span className="font-mono text-[11px] tabular-nums">
                    <span className="text-emerald-400">+{diff.added}</span>{" "}
                    <span className="text-rose-400">-{diff.removed}</span>
                  </span>
                )}
              </div>

              {editing ? (
                <textarea
                  value={editedText}
                  onChange={(e) => setEditedText(e.target.value)}
                  rows={14}
                  className="w-full rounded-md border bg-background p-2.5 font-mono text-xs text-foreground outline-none focus:border-primary"
                />
              ) : diff ? (
                <div className="max-h-72 overflow-auto rounded-md border bg-background font-mono text-[11px]">
                  {diff.lines.map((line, i) => (
                    <div
                      key={i}
                      className={cn(
                        "flex px-2 py-0.5 whitespace-pre",
                        line.kind === "insert" &&
                          "bg-emerald-500/15 text-emerald-300",
                        line.kind === "delete" && "bg-rose-500/15 text-rose-300",
                        line.kind === "equal" && "text-muted"
                      )}
                    >
                      <span className="w-8 shrink-0 text-right pr-2 opacity-50 tabular-nums select-none">
                        {line.old_line ?? ""}
                      </span>
                      <span className="w-8 shrink-0 text-right pr-2 opacity-50 tabular-nums select-none">
                        {line.new_line ?? ""}
                      </span>
                      <span className="w-4 shrink-0 select-none">
                        {line.kind === "insert"
                          ? "+"
                          : line.kind === "delete"
                            ? "-"
                            : " "}
                      </span>
                      <span>{line.content.replace(/\n$/, "")}</span>
                    </div>
                  ))}
                </div>
              ) : null}
            </div>
          )}

          <input
            value={rejectReason}
            onChange={(e) => setRejectReason(e.target.value)}
            placeholder="Optional rejection feedback returned to the AI agent..."
            className="w-full rounded-md border bg-background px-2.5 py-1.5 text-xs outline-none focus:border-rose-500/60"
          />
        </div>

        {/* Footer Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-b-lg border-t bg-surface-elevated/40 px-4 py-2.5">
          <button
            type="button"
            onClick={() => void handleReject()}
            className="h-8 flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 text-xs font-medium text-rose-400 hover:bg-rose-500/20 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
            Reject (Esc)
          </button>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setEditing(!editing)}
              className="h-8 flex items-center gap-1.5 rounded-md border px-3 text-xs text-muted hover:text-foreground cursor-pointer"
            >
              <Edit3 className="h-3.5 w-3.5" />
              {editing ? "Back to Diff" : "Edit"}
            </button>

            {request.environment === "dev" && !request.payload.use_sudo && (
              <div className="relative" ref={autoMenuRef}>
                <button
                  type="button"
                  disabled={busyAuto}
                  onClick={() => setShowAutoMenu((v) => !v)}
                  title="Configure OPEN Fast Auto-Approve (synced with the top bar Auto-Approve control; commands use fast_auto_approve_allow)"
                  className={cn(
                    "h-8 flex items-center gap-1.5 rounded-md border px-3 text-xs font-medium cursor-pointer disabled:opacity-50 transition-colors",
                    sessionAutoActive
                      ? sessionAutoScope === "full_dev"
                        ? "border-orange-500/60 bg-orange-500/20 text-orange-200 hover:bg-orange-500/30"
                        : "border-amber-500/60 bg-amber-500/20 text-amber-200 hover:bg-amber-500/30"
                      : "border-amber-500/50 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25"
                  )}
                >
                  <Zap className="h-3.5 w-3.5" />
                  <span>
                    {sessionAutoActive
                      ? sessionAutoScope === "full_dev"
                        ? "AUTO: FULL DEV"
                        : sessionAutoScope === "files_and_commands"
                          ? "AUTO: SAFE CMDS"
                          : "AUTO: FILES"
                      : "Approve & Auto"}
                  </span>
                  <ChevronDown className="h-3 w-3 opacity-75" />
                </button>

                {showAutoMenu && (
                  <div className="absolute bottom-full right-0 z-50 mb-1.5 w-80 rounded-lg border bg-surface p-3 shadow-2xl space-y-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-foreground flex items-center gap-1.5">
                        <Zap className="h-3.5 w-3.5 text-amber-400" />
                        OPEN Fast Auto-Approve
                      </span>
                      {sessionAutoActive && (
                        <button
                          type="button"
                          disabled={busyAuto}
                          onClick={() => void handleTurnOffAuto()}
                          className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium text-rose-400 hover:bg-rose-500/25 cursor-pointer"
                        >
                          Turn OFF
                        </button>
                      )}
                    </div>

                    <div className="space-y-1">
                      <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                        Scope
                      </span>
                      <div className="grid grid-cols-3 gap-1">
                        {(
                          [
                            { id: "files_only", label: "Files only" },
                            { id: "files_and_commands", label: "Safe Cmds" },
                            { id: "full_dev", label: "Full Dev" },
                          ] as const
                        ).map((sc) => (
                          <button
                            key={sc.id}
                            type="button"
                            onClick={() => setAutoScope(sc.id)}
                            className={cn(
                              "rounded border px-1.5 py-1 text-[11px] font-medium cursor-pointer transition-colors whitespace-nowrap",
                              autoScope === sc.id
                                ? sc.id === "full_dev"
                                  ? "border-orange-500/70 bg-orange-500/20 text-orange-300"
                                  : sc.id === "files_and_commands"
                                    ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
                                    : "border-primary bg-primary/15 text-primary"
                                : "border-border bg-background text-muted hover:text-foreground"
                            )}
                          >
                            {sc.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="space-y-1">
                      <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                        Approve now &amp; set duration
                      </span>
                      <div className="grid grid-cols-4 gap-1">
                        {(
                          [
                            { label: "15m", mins: 15 },
                            { label: "30m", mins: 30 },
                            { label: "1h", mins: 60 },
                            { label: "Session", mins: null },
                          ] as const
                        ).map((opt) => (
                          <button
                            key={opt.label}
                            type="button"
                            disabled={busyAuto}
                            onClick={() => void handleApproveAndAuto(opt.mins)}
                            className={cn(
                              "rounded border px-1.5 py-1 font-mono text-[11px] cursor-pointer transition-colors disabled:opacity-50",
                              sessionAutoActive &&
                                opt.mins === null &&
                                !activeSession?.auto_approve_expires_at
                                ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
                                : "border-border bg-background text-foreground hover:border-amber-500/60 hover:bg-amber-500/15"
                            )}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <p className="text-[10px] leading-snug text-muted">
                      {autoScope === "full_dev" ? (
                        <>
                          <strong className="text-orange-300">Full Dev:</strong>{" "}
                          auto-approves writes &amp; all commands on this dev
                          host (<code>docker exec</code>, <code>curl</code>,
                          scripts, globs).
                        </>
                      ) : autoScope === "files_and_commands" ? (
                        <>
                          <strong className="text-amber-300">Safe Cmds:</strong>{" "}
                          auto-approves writes &amp; commands in{" "}
                          <code>fast_auto_approve_allow</code>.
                        </>
                      ) : (
                        <>
                          <strong className="text-primary">Files only:</strong>{" "}
                          auto-approves file edits inside{" "}
                          <code>write_paths</code>.
                        </>
                      )}{" "}
                      Secret Shield, <code>hard_block</code>, <code>sudo</code>,{" "}
                      <code>env</code> &amp; snapshots always stay enforced.
                    </p>

                    <div className="border-t pt-2">
                      <button
                        type="button"
                        onClick={() => {
                          setShowAutoMenu(false);
                          setShowPolicyModal(true, "dev");
                        }}
                        className="w-full flex items-center justify-between rounded border border-border bg-background px-2 py-1 text-[10.5px] text-muted hover:text-foreground cursor-pointer"
                      >
                        <span>OPEN defaults &amp; command allowlist…</span>
                        <SlidersHorizontal className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            <button
              type="button"
              onClick={() => void handleApprove()}
              className="h-8 flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 text-xs font-semibold text-white hover:bg-emerald-500 cursor-pointer"
            >
              <Check className="h-3.5 w-3.5" />
              {editing ? "Approve Edited (Ctrl+Enter)" : "Approve (Ctrl+Enter)"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
