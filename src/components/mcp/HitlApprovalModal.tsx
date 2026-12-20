import { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  Edit3,
  FileDiff,
  ShieldAlert,
  Terminal,
  X,
  Zap,
} from "lucide-react";

import {
  type AutoApproveScope,
  resolveHitlApproval,
  setAutoApprove,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { ENV_STYLES } from "@/components/shared/envStyles";

const HITL_TIMEOUT_SECS = 300;

export function HitlApprovalModal() {
  const { hitlQueue, shiftHitlRequest, updateSession } = useWorkspaceStore();
  const active = hitlQueue[0] ?? null;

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
    if (active.request.payload.kind === "command_exec") {
      setEditedText(active.request.payload.command);
      setAutoScope("files_only");
    } else {
      setEditedText(active.request.payload.proposed_content);
      setAutoScope("files_only");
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
    async (minutes: number | null) => {
      if (!active || busyAuto) return;
      setBusyAuto(true);
      try {
        const updated = await setAutoApprove(
          active.request.session_id,
          true,
          autoScope,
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

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-[2px] p-4">
      <div
        className={cn(
          "flex max-h-[85vh] w-full max-w-3xl flex-col rounded-lg border bg-surface shadow-2xl overflow-hidden",
          envStyle.ring
        )}
      >
        {/* Top Colored Risk Banner */}
        <div className={cn("h-1 w-full", envStyle.glow)} />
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
        <div className="flex flex-wrap items-center justify-between gap-2 border-t bg-surface-elevated/40 px-4 py-2.5">
          <button
            type="button"
            onClick={() => void handleReject()}
            className="flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-400 hover:bg-rose-500/20 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
            Reject (Esc)
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setEditing(!editing)}
              className="flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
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
                  title="Approve this request and enable OPEN Fast Auto-Approve for subsequent requests (Secret Shield, hard_block, sudo & snapshots stay enforced)"
                  className="flex items-center gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/15 px-2.5 py-1.5 text-xs font-medium text-amber-300 hover:bg-amber-500/25 cursor-pointer disabled:opacity-50"
                >
                  <Zap className="h-3.5 w-3.5" />
                  <span>Approve &amp; Auto</span>
                  <ChevronDown className="h-3 w-3 opacity-75" />
                </button>

                {showAutoMenu && (
                  <div className="absolute bottom-full right-0 z-50 mb-1.5 w-64 rounded-lg border bg-surface p-3 shadow-2xl space-y-2.5 text-xs">
                    <div className="font-semibold text-foreground flex items-center gap-1.5">
                      <Zap className="h-3.5 w-3.5 text-amber-400" />
                      Approve &amp; Auto-Approve (OPEN)
                    </div>
                    <div className="grid grid-cols-2 gap-1">
                      <button
                        type="button"
                        onClick={() => setAutoScope("files_only")}
                        className={cn(
                          "rounded border px-2 py-1 text-[11px] font-medium cursor-pointer transition-colors",
                          autoScope === "files_only"
                            ? "border-primary bg-primary/15 text-primary"
                            : "border-border bg-background text-muted hover:text-foreground"
                        )}
                      >
                        Files only
                      </button>
                      <button
                        type="button"
                        onClick={() => setAutoScope("files_and_commands")}
                        className={cn(
                          "rounded border px-2 py-1 text-[11px] font-medium cursor-pointer transition-colors",
                          autoScope === "files_and_commands"
                            ? "border-amber-500/60 bg-amber-500/15 text-amber-300"
                            : "border-border bg-background text-muted hover:text-foreground"
                        )}
                      >
                        Files + Cmds
                      </button>
                    </div>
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
                          className="rounded border border-border bg-background px-1.5 py-1 font-mono text-[11px] text-foreground hover:border-amber-500/60 hover:bg-amber-500/15 cursor-pointer transition-colors disabled:opacity-50"
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                    <p className="text-[10px] leading-snug text-muted">
                      Approves now and auto-approves follow-up{" "}
                      {autoScope === "files_and_commands"
                        ? "writes & commands"
                        : "file writes"}
                      . Secret Shield, <code>hard_block</code>, <code>sudo</code>{" "}
                      &amp; snapshots stay enforced.
                    </p>
                  </div>
                )}
              </div>
            )}

            <button
              type="button"
              onClick={() => void handleApprove()}
              className="flex items-center gap-1.5 rounded-md bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 cursor-pointer"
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
