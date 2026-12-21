import { useEffect, useMemo, useState } from "react";
import {
  open as openFileDialog,
  save as saveFileDialog,
} from "@tauri-apps/plugin-dialog";
import {
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  FolderOpen,
  Lock,
  RotateCcw,
  Save,
  SearchCheck,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Upload,
  X,
} from "lucide-react";

import {
  evaluatePathWithProfile,
  exportPolicyBundle,
  importPolicyBundle,
  isTauriRuntime,
  listPolicyPresets,
  resetPolicyProfile,
  savePolicyProfile,
  type EnvironmentTier,
  type PathAccessVerdict,
  type PolicyProfile,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { ENV_STYLES } from "@/components/shared/envStyles";

interface RawTextFields {
  readPaths: string;
  writePaths: string;
  denyPaths: string;
  autoAllow: string;
  requireHitl: string;
  hardBlock: string;
  fastAutoApproveAllow: string;
}

function parseLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function toRawFields(profile: PolicyProfile): RawTextFields {
  return {
    readPaths: profile.paths.read_paths.join("\n"),
    writePaths: profile.paths.write_paths.join("\n"),
    denyPaths: profile.paths.deny_paths.join("\n"),
    autoAllow: profile.commands.auto_allow.join("\n"),
    requireHitl: profile.commands.require_hitl.join("\n"),
    hardBlock: profile.commands.hard_block.join("\n"),
    fastAutoApproveAllow: (profile.commands.fast_auto_approve_allow ?? []).join("\n"),
  };
}

export function PolicyEditorModal() {
  const {
    showPolicyModal,
    policyModalEnv,
    setShowPolicyModal,
    presets,
    setPresets,
  } = useWorkspaceStore();

  const [selectedId, setSelectedId] = useState<EnvironmentTier>("prod");
  const [viewMode, setViewMode] = useState<"overview" | "edit">("overview");
  const [draft, setDraft] = useState<PolicyProfile | null>(null);
  const [rawFields, setRawFields] = useState<RawTextFields>({
    readPaths: "",
    writePaths: "",
    denyPaths: "",
    autoAllow: "",
    requireHitl: "",
    hardBlock: "",
    fastAutoApproveAllow: "",
  });
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [testPath, setTestPath] = useState("/docker-data/docker-compose.yml");
  const [testBreakGlass, setTestBreakGlass] = useState(false);
  const [testVerdict, setTestVerdict] = useState<PathAccessVerdict | null>(null);

  useEffect(() => {
    if (showPolicyModal) {
      setSelectedId(policyModalEnv);
      setViewMode("overview");
    }
  }, [showPolicyModal, policyModalEnv]);

  useEffect(() => {
    if (!showPolicyModal) return;
    const found = presets.find((p) => p.id === selectedId) ?? presets[0] ?? null;
    if (found) {
      const cloned = structuredClone(found);
      setDraft(cloned);
      setRawFields(toRawFields(cloned));
    } else {
      setDraft(null);
    }
    setSavedNotice(null);
  }, [showPolicyModal, selectedId, presets]);

  const liveDraft = useMemo<PolicyProfile | null>(() => {
    if (!draft) return null;
    return {
      ...draft,
      paths: {
        read_paths: parseLines(rawFields.readPaths),
        write_paths: parseLines(rawFields.writePaths),
        deny_paths: parseLines(rawFields.denyPaths),
      },
      commands: {
        auto_allow: parseLines(rawFields.autoAllow),
        require_hitl: parseLines(rawFields.requireHitl),
        hard_block: parseLines(rawFields.hardBlock),
        fast_auto_approve_allow:
          draft.environment === "dev"
            ? parseLines(rawFields.fastAutoApproveAllow)
            : [],
      },
    };
  }, [draft, rawFields]);

  useEffect(() => {
    if (!showPolicyModal || !liveDraft || !testPath.trim()) return;
    let cancelled = false;
    void evaluatePathWithProfile(liveDraft, testPath.trim(), testBreakGlass)
      .then((verdict) => {
        if (!cancelled) setTestVerdict(verdict);
      })
      .catch(() => {
        if (!cancelled) setTestVerdict(null);
      });
    return () => {
      cancelled = true;
    };
  }, [showPolicyModal, liveDraft, testPath, testBreakGlass]);

  if (!showPolicyModal || !draft || !liveDraft) return null;

  const activeStyle = ENV_STYLES[selectedId];
  const isLockedTier = selectedId === "locked";

  const handleSave = async () => {
    setSaving(true);
    try {
      await savePolicyProfile(liveDraft);
      const updated = await listPolicyPresets();
      if (updated.length > 0) setPresets(updated);
      setSavedNotice("AI profile saved to local TOML store.");
      setTimeout(() => setSavedNotice(null), 2200);
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    setSaving(true);
    try {
      const def = await resetPolicyProfile(selectedId);
      setDraft(def);
      setRawFields(toRawFields(def));
      const updated = await listPolicyPresets();
      if (updated.length > 0) setPresets(updated);
      setSavedNotice(`Reset ${activeStyle.name} profile to default template.`);
      setTimeout(() => setSavedNotice(null), 2200);
    } finally {
      setSaving(false);
    }
  };

  const handleExportBundle = async () => {
    if (!isTauriRuntime()) return;
    setSaving(true);
    try {
      const chosen = await saveFileDialog({
        defaultPath: "wizssh-team-policies.json",
        filters: [
          { name: "JSON Policy Bundle", extensions: ["json"] },
          { name: "TOML Policy Bundle", extensions: ["toml"] },
        ],
      });
      if (!chosen) return;
      const fmt = chosen.toLowerCase().endsWith(".toml") ? "toml" : "json";
      await exportPolicyBundle(fmt, null, "WizSSH Team Policy Bundle", chosen);
      setSavedNotice(`Exported team policy bundle (${fmt.toUpperCase()}).`);
      setTimeout(() => setSavedNotice(null), 3000);
    } catch (err) {
      setSavedNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleImportBundle = async () => {
    if (!isTauriRuntime()) return;
    setSaving(true);
    try {
      const chosen = await openFileDialog({
        filters: [{ name: "Policy Bundle (JSON / TOML)", extensions: ["json", "toml"] }],
      });
      if (!chosen || Array.isArray(chosen)) return;
      const summary = await importPolicyBundle(chosen);
      const updated = await listPolicyPresets();
      if (updated.length > 0) {
        setPresets(updated);
        const match = updated.find((p) => p.id === selectedId);
        if (match) {
          const cloned = structuredClone(match);
          setDraft(cloned);
          setRawFields(toRawFields(cloned));
        }
      }
      const warnSuffix =
        summary.warnings.length > 0 ? ` (${summary.warnings[0]})` : "";
      setSavedNotice(
        `Imported ${summary.count} profiles: ${summary.imported_ids.join(", ")}${warnSuffix}`
      );
      setTimeout(() => setSavedNotice(null), 4500);
    } catch (err) {
      setSavedNotice(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4">
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col rounded-lg border bg-surface shadow-2xl overflow-hidden">
        {/* Modal Header */}
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Shield className="h-4 w-4 text-primary" />
            <span>AI Access Profiles &amp; Secret Shield</span>
          </div>
          <button
            type="button"
            onClick={() => setShowPolicyModal(false)}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Profile Selector + Mode Switcher + Team Bundle Controls */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-surface-elevated/30 px-4 py-2">
          <div className="flex flex-wrap gap-1.5">
            {(["dev", "staging", "prod", "locked"] as EnvironmentTier[]).map(
              (tier) => {
                const st = ENV_STYLES[tier];
                return (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => setSelectedId(tier)}
                    className={cn(
                      "flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-semibold cursor-pointer transition-colors",
                      selectedId === tier
                        ? st.badge
                        : "border-border bg-background text-muted hover:text-foreground"
                    )}
                  >
                    <span className={cn("h-2 w-2 rounded-full", st.dot)} />
                    <span>{st.name}</span>
                  </button>
                );
              }
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <div className="flex items-center rounded-md border bg-background p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setViewMode("overview")}
                className={cn(
                  "rounded px-2 py-0.5 font-medium cursor-pointer transition-colors",
                  viewMode === "overview"
                    ? "bg-primary/15 text-primary"
                    : "text-muted hover:text-foreground"
                )}
              >
                Overview
              </button>
              <button
                type="button"
                onClick={() => setViewMode("edit")}
                className={cn(
                  "flex items-center gap-1 rounded px-2 py-0.5 font-medium cursor-pointer transition-colors",
                  viewMode === "edit"
                    ? "bg-primary/15 text-primary"
                    : "text-muted hover:text-foreground"
                )}
              >
                <SlidersHorizontal className="h-3 w-3" />
                Edit Rules
              </button>
            </div>

            <button
              type="button"
              disabled={saving}
              onClick={() => void handleImportBundle()}
              title="Import shared team profiles (JSON or TOML)"
              className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] text-muted hover:text-foreground cursor-pointer"
            >
              <Upload className="h-3 w-3" /> Import
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleExportBundle()}
              title="Export all AI profiles as a team bundle (JSON or TOML)"
              className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] text-muted hover:text-foreground cursor-pointer"
            >
              <Download className="h-3 w-3" /> Export
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleReset()}
              className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] text-muted hover:text-foreground cursor-pointer"
            >
              <RotateCcw className="h-3 w-3" /> Reset
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3.5 text-xs">
          {/* Live Path Tester */}
          <div className="flex flex-wrap items-center gap-2 rounded-md border bg-primary/[0.04] px-3 py-2">
            <SearchCheck className="h-4 w-4 text-primary shrink-0" />
            <span className="font-medium text-foreground">Test path:</span>
            <input
              value={testPath}
              onChange={(e) => setTestPath(e.target.value)}
              placeholder="/opt/myapp/.env or /docker-data/compose.yml"
              className="min-w-52 flex-1 rounded border bg-background px-2 py-1 font-mono text-[11px] outline-none focus:border-primary"
            />
            {selectedId === "prod" && (
              <label className="flex items-center gap-1 text-[11px] text-muted cursor-pointer">
                <input
                  type="checkbox"
                  checked={testBreakGlass}
                  onChange={(e) => setTestBreakGlass(e.target.checked)}
                />
                Break-Glass ON
              </label>
            )}
            {testVerdict && <TesterVerdict verdict={testVerdict} />}
          </div>

          {viewMode === "overview" ? (
            <>
              {isLockedTier ? (
                <div className="rounded-lg border border-slate-500/35 bg-slate-500/10 p-5 text-center space-y-2">
                  <div className="mx-auto flex h-9 w-9 items-center justify-center rounded-full border border-slate-500/40 bg-slate-500/15 text-slate-300">
                    <Lock className="h-4 w-4" />
                  </div>
                  <h3 className="text-sm font-semibold text-foreground">
                    Human-Only Profile (MCP Isolation)
                  </h3>
                  <p className="mx-auto max-w-lg text-[11px] leading-relaxed text-muted">
                    Hosts on this profile are completely invisible to AI / MCP agents
                    (excluded from <code>get_workspace_context</code>,{" "}
                    <code>list_available_hosts</code>, and{" "}
                    <code>connect_saved_host</code>). You keep full manual SSH, SFTP,
                    Health, Docker, and Terminal access.
                  </p>
                </div>
              ) : (
                <>
                  {/* Hero Summary Card */}
                  <div className={cn("rounded-lg border p-3.5 space-y-2.5", activeStyle.badge)}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className={cn("h-2.5 w-2.5 rounded-full", activeStyle.dot)} />
                        <span className="text-sm font-semibold text-foreground">
                          {activeStyle.name}
                        </span>
                        <span className="rounded border border-current/25 px-1.5 py-0.5 font-mono text-[10px] opacity-80">
                          {activeStyle.label}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                        <StatusPill
                          ok={liveDraft.mcp_visible}
                          label={liveDraft.mcp_visible ? "MCP Visible" : "Hidden from MCP"}
                        />
                        <StatusPill
                          ok={liveDraft.allow_ai_writes}
                          warn={
                            liveDraft.require_break_glass_for_writes ||
                            (selectedId === "dev" &&
                              (!liveDraft.require_diff_on_write ||
                                Boolean(liveDraft.auto_approve_commands)))
                          }
                          label={
                            liveDraft.require_break_glass_for_writes
                              ? "Writes locked until Break-Glass"
                              : liveDraft.allow_ai_writes
                                ? selectedId === "dev" &&
                                  !liveDraft.require_diff_on_write &&
                                  liveDraft.auto_approve_commands
                                  ? "Auto-Approve: Files + Cmds"
                                  : selectedId === "dev" &&
                                      !liveDraft.require_diff_on_write
                                    ? "Auto-Approve: File Edits"
                                    : selectedId === "dev" &&
                                        liveDraft.auto_approve_commands
                                      ? "Auto-Approve: Commands"
                                      : "AI Edits via HITL Diff"
                                : "Read-Only"
                          }
                        />
                        <StatusPill ok={liveDraft.auto_snapshot_on_write} label="Auto-Snapshot" />
                      </div>
                    </div>
                    <p className="text-[11px] text-foreground/90 leading-relaxed">
                      {liveDraft.description || activeStyle.summary}
                    </p>
                  </div>

                  {/* Card 1: Files & Folders */}
                  <div className="rounded-lg border bg-surface-elevated/30 p-3.5 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                        <FolderOpen className="h-3.5 w-3.5 text-primary" />
                        Files &amp; Secret Shield
                      </span>
                      <button
                        type="button"
                        onClick={() => setViewMode("edit")}
                        className="text-[10px] font-medium text-primary hover:underline cursor-pointer"
                      >
                        Customize paths →
                      </button>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
                      <ChipGroup
                        title="AI Can Read"
                        tone="sky"
                        items={liveDraft.paths.read_paths}
                        emptyText="No read paths configured"
                      />
                      <ChipGroup
                        title="AI Can Propose Edits (HITL Diff)"
                        tone="primary"
                        items={liveDraft.paths.write_paths}
                        emptyText="No writable folders"
                      />
                    </div>

                    <div className="rounded border border-rose-500/25 bg-rose-500/[0.06] px-2.5 py-2 space-y-1.5">
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="flex items-center gap-1.5 font-medium text-rose-400">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Secret Shield Always Blocked
                        </span>
                        <span className="font-mono text-[10px] text-rose-300/80">
                          {liveDraft.paths.deny_paths.length} rules enforced
                        </span>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {liveDraft.paths.deny_paths.slice(0, 8).map((p) => (
                          <code
                            key={p}
                            className="rounded border border-rose-500/25 bg-background/70 px-1.5 py-0.5 font-mono text-[10px] text-rose-300"
                          >
                            {p}
                          </code>
                        ))}
                        {liveDraft.paths.deny_paths.length > 8 && (
                          <span className="rounded px-1.5 py-0.5 font-mono text-[10px] text-rose-300/80">
                            +{liveDraft.paths.deny_paths.length - 8} more
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Card 2: Shell Commands */}
                  <div className="rounded-lg border bg-surface-elevated/30 p-3.5 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                        <Terminal className="h-3.5 w-3.5 text-emerald-400" />
                        Shell Command Guard
                      </span>
                      <button
                        type="button"
                        onClick={() => setViewMode("edit")}
                        className="text-[10px] font-medium text-primary hover:underline cursor-pointer"
                      >
                        Customize commands →
                      </button>
                    </div>

                    <CommandRow
                      label="Auto-Allowed"
                      hint="Read-only diagnostics run immediately"
                      tone="emerald"
                      items={liveDraft.commands.auto_allow}
                    />
                    <CommandRow
                      label="Requires HITL"
                      hint="Pauses for your explicit confirmation"
                      tone="amber"
                      items={liveDraft.commands.require_hitl}
                    />
                    <CommandRow
                      label="Hard-Blocked"
                      hint="Never allowed via AI/MCP"
                      tone="rose"
                      items={liveDraft.commands.hard_block}
                    />
                  </div>
                </>
              )}

              {/* Quick 4-Profile Comparison Strip */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2 pt-1">
                {(["dev", "staging", "prod", "locked"] as EnvironmentTier[]).map(
                  (tier) => {
                    const st = ENV_STYLES[tier];
                    const active = tier === selectedId;
                    return (
                      <button
                        key={tier}
                        type="button"
                        onClick={() => setSelectedId(tier)}
                        className={cn(
                          "rounded-md border p-2 text-left transition-colors cursor-pointer",
                          active
                            ? st.badge
                            : "bg-background/60 text-muted hover:text-foreground"
                        )}
                      >
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold">
                          <span className={cn("h-2 w-2 rounded-full", st.dot)} />
                          <span>{st.name}</span>
                        </div>
                        <p className="mt-1 text-[10px] leading-snug opacity-85">
                          {st.summary}
                        </p>
                      </button>
                    );
                  }
                )}
              </div>
            </>
          ) : (
            <>
              {/* Advanced Edit Rules Mode */}
              <div className="flex flex-wrap gap-4 rounded-md border bg-surface-elevated/40 p-2.5">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={isLockedTier}
                    checked={draft.mcp_visible}
                    onChange={(e) =>
                      setDraft({ ...draft, mcp_visible: e.target.checked })
                    }
                  />
                  <span>Visible to MCP / AI</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={isLockedTier}
                    checked={draft.allow_ai_writes}
                    onChange={(e) =>
                      setDraft({ ...draft, allow_ai_writes: e.target.checked })
                    }
                  />
                  <span>Allow AI Writes</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={isLockedTier}
                    checked={draft.require_break_glass_for_writes}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        require_break_glass_for_writes: e.target.checked,
                      })
                    }
                  />
                  <span>Require Break-Glass Timer</span>
                </label>
                {isLockedTier && (
                  <span className="text-[10px] text-amber-400">
                    Human-Only enforces MCP invisibility &amp; read-only invariants.
                  </span>
                )}
              </div>

              {selectedId === "dev" && (
                <div className="rounded-md border border-emerald-500/30 bg-emerald-500/[0.06] p-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold text-emerald-300">
                      Permanent Fast-Dev Auto-Approve (OPEN only)
                    </span>
                    {!parseLines(rawFields.writePaths).includes("/**") && (
                      <button
                        type="button"
                        onClick={() =>
                          setRawFields((prev) => ({
                            ...prev,
                            writePaths: prev.writePaths.trim()
                              ? `/**\n${prev.writePaths}`
                              : "/**",
                          }))
                        }
                        className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-200 hover:bg-emerald-500/25 cursor-pointer"
                        title="Allow AI writes across all non-secret paths on OPEN (Secret Shield deny_paths still takes highest precedence)"
                      >
                        + Allow all write paths (/**)
                      </button>
                    )}
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={!draft.require_diff_on_write}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            require_diff_on_write: !e.target.checked,
                          })
                        }
                      />
                      <span>
                        Auto-approve file edits without HITL Diff{" "}
                        <span className="text-muted">
                          (keeps auto-snapshots, write_paths &amp; Secret Shield)
                        </span>
                      </span>
                    </label>
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(draft.auto_approve_commands)}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            auto_approve_commands: e.target.checked,
                          })
                        }
                      />
                      <span>
                        Auto-approve allowlisted dev commands &amp; Docker actions{" "}
                        <span className="text-muted">
                          (uses <code>fast_auto_approve_allow</code> below;{" "}
                          <code>hard_block</code>, <code>sudo</code>, <code>env</code> &amp;
                          Secret Shield stay protected)
                        </span>
                      </span>
                    </label>
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="font-medium text-foreground">
                    Allowed Read Folders / Globs
                  </span>
                  <textarea
                    rows={6}
                    value={rawFields.readPaths}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        readPaths: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-primary"
                  />
                </label>

                <label className="space-y-1">
                  <span className="font-medium text-primary">
                    Allowed Write Folders (HITL Diff)
                  </span>
                  <textarea
                    rows={6}
                    value={rawFields.writePaths}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        writePaths: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-primary"
                  />
                </label>

                <label className="space-y-1">
                  <span className="font-medium text-rose-400">
                    Secret Shield Deny Patterns
                  </span>
                  <textarea
                    rows={6}
                    value={rawFields.denyPaths}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        denyPaths: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-rose-500/60"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <label className="space-y-1">
                  <span className="font-medium text-emerald-400">
                    Auto-Allow Commands (Read-Only)
                  </span>
                  <textarea
                    rows={5}
                    value={rawFields.autoAllow}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        autoAllow: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-emerald-500/60"
                  />
                </label>

                <label className="space-y-1">
                  <span className="font-medium text-amber-400">
                    Require HITL Approval Commands
                  </span>
                  <textarea
                    rows={5}
                    value={rawFields.requireHitl}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        requireHitl: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-amber-500/60"
                  />
                </label>

                <label className="space-y-1">
                  <span className="font-medium text-rose-400">
                    Hard-Block Commands (Never AI)
                  </span>
                  <textarea
                    rows={5}
                    value={rawFields.hardBlock}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        hardBlock: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-rose-500/60"
                  />
                </label>
              </div>

              {draft.environment === "dev" && (
                <label className="block space-y-1">
                  <span className="font-medium text-amber-400">
                    OPEN Fast Auto-Approve Allowlist (Files + Cmds only — everything else requires HITL)
                  </span>
                  <textarea
                    rows={4}
                    value={rawFields.fastAutoApproveAllow}
                    onChange={(e) =>
                      setRawFields((prev) => ({
                        ...prev,
                        fastAutoApproveAllow: e.target.value,
                      }))
                    }
                    className="w-full rounded-md border bg-background p-2 font-mono text-[11px] outline-none focus:border-amber-500/60"
                  />
                </label>
              )}
            </>
          )}
        </div>

        <div className="flex items-center justify-between border-t bg-surface-elevated/40 px-4 py-2.5">
          <span className="text-[11px] text-emerald-400">
            {savedNotice ?? ""}
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setShowPolicyModal(false)}
              className="rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
            >
              Close
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="flex items-center gap-1.5 rounded-md bg-primary px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 cursor-pointer"
            >
              <Save className="h-3.5 w-3.5" /> Save Profile
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function StatusPill({
  ok,
  warn,
  label,
}: {
  ok: boolean;
  warn?: boolean;
  label: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-medium",
        warn
          ? "border-amber-500/35 bg-amber-500/15 text-amber-300"
          : ok
            ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
            : "border-border bg-background/60 text-muted"
      )}
    >
      <CheckCircle2 className="h-2.5 w-2.5" />
      {label}
    </span>
  );
}

function ChipGroup({
  title,
  tone,
  items,
  emptyText,
}: {
  title: string;
  tone: "sky" | "primary";
  items: string[];
  emptyText: string;
}) {
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between">
        <span className="font-medium text-foreground">{title}</span>
        <span className="font-mono text-[10px] text-muted">{items.length}</span>
      </div>
      {items.length === 0 ? (
        <div className="text-[10px] text-muted italic">{emptyText}</div>
      ) : (
        <div className="flex flex-wrap gap-1">
          {items.slice(0, 6).map((item) => (
            <code
              key={item}
              className={cn(
                "rounded border px-1.5 py-0.5 font-mono text-[10px]",
                tone === "primary"
                  ? "border-primary/30 bg-primary/10 text-primary"
                  : "border-sky-500/30 bg-sky-500/10 text-sky-300"
              )}
            >
              {item}
            </code>
          ))}
          {items.length > 6 && (
            <span className="rounded px-1.5 py-0.5 font-mono text-[10px] text-muted">
              +{items.length - 6} more
            </span>
          )}
        </div>
      )}
    </div>
  );
}

function CommandRow({
  label,
  hint,
  tone,
  items,
}: {
  label: string;
  hint: string;
  tone: "emerald" | "amber" | "rose";
  items: string[];
}) {
  const toneCls =
    tone === "emerald"
      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
      : tone === "amber"
        ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
        : "border-rose-500/30 bg-rose-500/10 text-rose-300";
  return (
    <div className="flex flex-col sm:flex-row sm:items-center gap-2 rounded border bg-background/60 px-2.5 py-1.5">
      <div className="w-44 shrink-0">
        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-foreground">
          <span>{label}</span>
          <span className="font-mono text-[10px] text-muted">({items.length})</span>
        </div>
        <div className="text-[10px] text-muted">{hint}</div>
      </div>
      <div className="flex flex-wrap gap-1 min-w-0 flex-1">
        {items.slice(0, 8).map((cmd) => (
          <code
            key={cmd}
            className={cn("rounded border px-1.5 py-0.5 font-mono text-[10px]", toneCls)}
          >
            {cmd}
          </code>
        ))}
        {items.length > 8 && (
          <span className="px-1.5 py-0.5 font-mono text-[10px] text-muted">
            +{items.length - 8} more
          </span>
        )}
      </div>
    </div>
  );
}

function TesterVerdict({ verdict }: { verdict: PathAccessVerdict }) {
  switch (verdict) {
    case "secret_blocked":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-medium text-rose-400">
          <ShieldAlert className="h-3 w-3" /> Blocked (Secret Shield)
        </span>
      );
    case "out_of_scope":
      return (
        <span className="inline-flex items-center gap-1 rounded border bg-surface px-2 py-0.5 text-[10px] text-muted">
          <EyeOff className="h-3 w-3" /> Hidden from AI
        </span>
      );
    case "read_only":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 text-[10px] font-medium text-amber-400">
          <Eye className="h-3 w-3" /> AI Read-Only
        </span>
      );
    case "read_write":
      return (
        <span className="inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/15 px-2 py-0.5 text-[10px] font-medium text-primary">
          <ShieldCheck className="h-3 w-3" /> AI Read &amp; Propose Diff
        </span>
      );
  }
}
