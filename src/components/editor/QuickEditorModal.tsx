import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import CodeMirror from "@uiw/react-codemirror";
import { yaml } from "@codemirror/lang-yaml";
import { json } from "@codemirror/lang-json";
import { javascript } from "@codemirror/lang-javascript";
import { python } from "@codemirror/lang-python";
import { markdown } from "@codemirror/lang-markdown";
import { StreamLanguage } from "@codemirror/language";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { nginx } from "@codemirror/legacy-modes/mode/nginx";
import { dockerFile } from "@codemirror/legacy-modes/mode/dockerfile";
import { toml } from "@codemirror/legacy-modes/mode/toml";
import { properties } from "@codemirror/legacy-modes/mode/properties";
import { oneDark } from "@codemirror/theme-one-dark";
import type { Extension } from "@codemirror/state";
import {
  CheckCircle2,
  Eye,
  FileDiff,
  History,
  KeyRound,
  Play,
  RotateCcw,
  Save,
  ShieldAlert,
  X,
} from "lucide-react";

import {
  listFileSnapshots,
  previewDiff,
  rollbackFileSnapshot,
  setSudoPassword,
  sftpReadFileSafe,
  sftpSaveFile,
  sshExecCommand,
  type DiffPreview,
  type FileSnapshot,
  type SessionSummary,
  type ValidationHookSuggestion,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { formatBytes } from "@/components/shared/envStyles";

interface QuickEditorModalProps {
  session: SessionSummary;
  path: string;
  initialContent: string;
  initialSha256?: string | null;
  hadInvalidUtf8?: boolean;
  isNewFile?: boolean;
  readOnly?: boolean;
  truncatedTotalBytes?: number | null;
  onClose: () => void;
  onSaved: () => void;
}

function detectLanguageExtension(remotePath: string): {
  label: string;
  extensions: Extension[];
} {
  const filename = remotePath.split("/").pop()?.toLowerCase() ?? "";

  if (filename === "dockerfile" || filename.startsWith("dockerfile.")) {
    return { label: "Dockerfile", extensions: [StreamLanguage.define(dockerFile)] };
  }
  if (filename.endsWith(".yml") || filename.endsWith(".yaml")) {
    return { label: "YAML", extensions: [yaml()] };
  }
  if (filename.endsWith(".json") || filename.endsWith(".jsonc")) {
    return { label: "JSON", extensions: [json()] };
  }
  if (
    filename.endsWith(".ts") ||
    filename.endsWith(".tsx") ||
    filename.endsWith(".js") ||
    filename.endsWith(".jsx") ||
    filename.endsWith(".mjs")
  ) {
    return {
      label: filename.endsWith("ts") || filename.endsWith("tsx") ? "TypeScript" : "JavaScript",
      extensions: [javascript({ typescript: filename.includes("ts"), jsx: filename.endsWith("x") })],
    };
  }
  if (filename.endsWith(".py")) {
    return { label: "Python", extensions: [python()] };
  }
  if (filename.endsWith(".md") || filename.endsWith(".markdown")) {
    return { label: "Markdown", extensions: [markdown()] };
  }
  if (
    filename.endsWith(".sh") ||
    filename.endsWith(".bash") ||
    filename.endsWith(".zsh") ||
    filename === ".bashrc" ||
    filename === ".profile"
  ) {
    return { label: "Shell", extensions: [StreamLanguage.define(shell)] };
  }
  if (
    filename.endsWith(".conf") ||
    remotePath.toLowerCase().includes("/nginx/")
  ) {
    return { label: "Nginx / Conf", extensions: [StreamLanguage.define(nginx)] };
  }
  if (filename.endsWith(".toml")) {
    return { label: "TOML", extensions: [StreamLanguage.define(toml)] };
  }
  if (
    filename.startsWith(".env") ||
    filename.endsWith(".ini") ||
    filename.endsWith(".service") ||
    filename.endsWith(".properties") ||
    filename.endsWith(".cfg")
  ) {
    return { label: "Config / INI", extensions: [StreamLanguage.define(properties)] };
  }

  return { label: "Plain Text", extensions: [] };
}

export function QuickEditorModal({
  session,
  path,
  initialContent,
  initialSha256 = null,
  hadInvalidUtf8 = false,
  isNewFile = false,
  readOnly = false,
  truncatedTotalBytes = null,
  onClose,
  onSaved,
}: QuickEditorModalProps) {
  const { theme, updateSession, setDirtyEditorSessionId } = useWorkspaceStore();
  const [isReadOnly, setIsReadOnly] = useState(readOnly);
  const [truncatedBytes, setTruncatedBytes] = useState<number | null>(
    truncatedTotalBytes
  );
  const [usesCrlf, setUsesCrlf] = useState(() => initialContent.includes("\r\n"));
  const normalizedInitial = useMemo(
    () => initialContent.replace(/\r\n/g, "\n"),
    [initialContent]
  );
  const [content, setContent] = useState(normalizedInitial);
  const [original, setOriginal] = useState(normalizedInitial);
  const [currentSha256, setCurrentSha256] = useState<string | null>(
    initialSha256
  );
  const [invalidUtf8Warning, setInvalidUtf8Warning] = useState(hadInvalidUtf8);
  const [conflictPrompt, setConflictPrompt] = useState<string | null>(null);
  const [createdOnce, setCreatedOnce] = useState(!isNewFile);
  const [tab, setTab] = useState<"edit" | "diff" | "snapshots">("edit");
  const [diff, setDiff] = useState<DiffPreview | null>(null);
  const [snapshots, setSnapshots] = useState<FileSnapshot[]>([]);
  const [saving, setSaving] = useState(false);
  const [useSudo, setUseSudo] = useState(false);
  const [sudoPrompt, setSudoPrompt] = useState(false);
  const [sudoRetryAction, setSudoRetryAction] = useState<
    | { kind: "save"; forceOverwrite: boolean }
    | { kind: "rollback"; snapId: string }
    | { kind: "hook"; hook: ValidationHookSuggestion }
    | null
  >(null);
  const [sudoInput, setSudoInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [savedBanner, setSavedBanner] = useState<string | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [hooks, setHooks] = useState<ValidationHookSuggestion[]>([]);
  const [hookOutput, setHookOutput] = useState<string | null>(null);

  const langInfo = useMemo(() => detectLanguageExtension(path), [path]);
  const isDirty = !createdOnce || content !== original;
  const lineCount = Math.max(1, content.split("\n").length);

  useEffect(() => {
    setDirtyEditorSessionId(!isReadOnly && isDirty ? session.session_id : null);
  }, [isReadOnly, isDirty, session.session_id, setDirtyEditorSessionId]);

  useEffect(() => {
    return () => {
      setDirtyEditorSessionId(null);
    };
  }, [setDirtyEditorSessionId]);

  const requestClose = useCallback(() => {
    if (!isReadOnly && isDirty) {
      setConfirmDiscard(true);
    } else {
      onClose();
    }
  }, [isReadOnly, isDirty, onClose]);

  useEffect(() => {
    void (async () => {
      try {
        const list = await listFileSnapshots(session.host_alias, path);
        setSnapshots(list);
      } catch {
        // ignore
      }
    })();
  }, [session.host_alias, path]);

  const openDiffTab = async () => {
    const d = await previewDiff(original, content);
    setDiff(d);
    setTab("diff");
  };

  const toRemoteEol = useCallback(
    (text: string) => (usesCrlf ? text.replace(/\r?\n/g, "\r\n") : text),
    [usesCrlf]
  );

  const performSave = useCallback(
    async (elevated: boolean, forceOverwrite = false) => {
      if (isReadOnly) {
        setError("File was truncated (> 1 MB) and opened read-only to prevent data loss.");
        return;
      }
      setSaving(true);
      setError(null);
      setConflictPrompt(null);
      setSavedBanner(null);
      try {
        const res = await sftpSaveFile({
          sessionId: session.session_id,
          path,
          originalContent: toRemoteEol(original),
          newContent: toRemoteEol(content),
          useSudo: elevated,
          expectedSha256: createdOnce ? currentSha256 : null,
          forceOverwrite,
        });
        setOriginal(content);
        setCreatedOnce(true);
        setCurrentSha256(res.new_sha256);
        setHooks(res.validation_hooks);
        setSavedBanner(
          res.snapshot_id
            ? `Saved safely (rollback snapshot ${res.snapshot_id.slice(0, 8)} created)`
            : "Saved successfully"
        );
        const updatedSnaps = await listFileSnapshots(session.host_alias, path);
        setSnapshots(updatedSnaps);
        onSaved();
      } catch (err) {
        const msg = String(err);
        const lower = msg.toLowerCase();
        if (msg.startsWith("CONFLICT:") || lower.includes("conflict:")) {
          setConflictPrompt(msg);
          return;
        }
        if (
          !elevated &&
          !session.sftp_only &&
          (lower.includes("permission denied") ||
            lower.includes("permissiondenied"))
        ) {
          setUseSudo(true);
          // Try passwordless sudo (`sudo -n` / `doas -n`) first; backend asks for password only if needed
          await performSave(true, forceOverwrite);
          return;
        } else if (
          elevated &&
          (lower.includes("sudo password required") ||
            lower.includes("incorrect password") ||
            lower.includes("authentication failed"))
        ) {
          setSudoRetryAction({ kind: "save", forceOverwrite });
          setSudoPrompt(true);
          if (lower.includes("incorrect") || lower.includes("authentication failed")) {
            setError(msg);
          }
        } else {
          setError(msg);
        }
      } finally {
        setSaving(false);
      }
    },
    [
      isReadOnly,
      session.session_id,
      session.host_alias,
      session.sftp_only,
      path,
      original,
      content,
      createdOnce,
      currentSha256,
      toRemoteEol,
      onSaved,
    ]
  );

  const saveActionRef = useRef<() => void>(() => {});
  saveActionRef.current = () => {
    if (!isReadOnly && !saving && isDirty) {
      void performSave(useSudo);
    }
  };
  const closeActionRef = useRef<() => void>(() => {});
  closeActionRef.current = requestClose;

  // Ctrl/Cmd+S save & Esc close shortcuts (registered once)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "s") {
        e.preventDefault();
        e.stopPropagation();
        saveActionRef.current();
      } else if (e.key === "Escape") {
        e.stopPropagation();
        closeActionRef.current();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, []);

  const reloadLatestFromServer = async () => {
    setError(null);
    setConflictPrompt(null);
    try {
      const res = await sftpReadFileSafe(session.session_id, path, 1024 * 1024);
      if (res.is_binary) {
        setError("Remote file is now binary and cannot be loaded in the text editor.");
        return;
      }
      setUsesCrlf(res.content.includes("\r\n"));
      const norm = res.content.replace(/\r\n/g, "\n");
      setOriginal(norm);
      setContent(norm);
      setCurrentSha256(res.sha256);
      setInvalidUtf8Warning(res.had_invalid_utf8);
      setIsReadOnly(res.truncated);
      setTruncatedBytes(res.truncated ? res.total_bytes : null);
      setSavedBanner(
        res.truncated
          ? "Reloaded preview (file > 1 MB, switched to Read-Only)."
          : "Reloaded latest version from server."
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const runHook = async (hook: ValidationHookSuggestion) => {
    setHookOutput("Running validation hook...");
    try {
      const res = await sshExecCommand({
        sessionId: session.session_id,
        command: hook.command,
        useSudo: hook.use_sudo,
      });
      setHookOutput(
        `$ ${hook.command} (exit ${res.exit_code}, ${res.duration_ms}ms)\n${res.stdout}${res.stderr}`
      );
    } catch (err) {
      const msg = String(err);
      const lower = msg.toLowerCase();
      if (
        lower.includes("sudo password required") ||
        lower.includes("incorrect password") ||
        lower.includes("authentication failed")
      ) {
        setSudoRetryAction({ kind: "hook", hook });
        setSudoPrompt(true);
        setHookOutput("Sudo password required — unlock sudo above to run this validation hook.");
      } else {
        setHookOutput(`Error: ${msg}`);
      }
    }
  };

  const handleRollback = async (snapId: string, elevatedOverride?: boolean) => {
    const elevated = elevatedOverride ?? useSudo;
    setSaving(true);
    setError(null);
    try {
      const restored = await rollbackFileSnapshot(
        session.session_id,
        snapId,
        elevated
      );
      setUsesCrlf(restored.includes("\r\n"));
      const norm = restored.replace(/\r\n/g, "\n");
      setOriginal(norm);
      setContent(norm);
      setSavedBanner(`Rolled back to snapshot ${snapId.slice(0, 8)}`);
      setTab("edit");
      onSaved();
      try {
        const latest = await sftpReadFileSafe(session.session_id, path, 1024 * 1024);
        setCurrentSha256(latest.sha256);
        setIsReadOnly(latest.truncated);
        setTruncatedBytes(latest.truncated ? latest.total_bytes : null);
      } catch {
        // ignore metadata refresh failure
      }
    } catch (err) {
      const msg = String(err);
      const lower = msg.toLowerCase();
      if (!elevated && !session.sftp_only && lower.includes("permission denied")) {
        setUseSudo(true);
        await handleRollback(snapId, true);
        return;
      } else if (
        elevated &&
        (lower.includes("sudo password required") ||
          lower.includes("incorrect password") ||
          lower.includes("authentication failed"))
      ) {
        setSudoRetryAction({ kind: "rollback", snapId });
        setSudoPrompt(true);
      } else {
        setError(msg);
      }
    } finally {
      setSaving(false);
    }
  };

  const unlockAndSave = async () => {
    if (!sudoInput) return;
    setError(null);
    try {
      const updated = await setSudoPassword(session.session_id, sudoInput, 600);
      updateSession(updated);
      setSudoInput("");
      setSudoPrompt(false);
      const pending = sudoRetryAction;
      setSudoRetryAction(null);
      if (pending?.kind === "rollback") {
        await handleRollback(pending.snapId, true);
      } else if (pending?.kind === "hook") {
        await runHook(pending.hook);
      } else {
        await performSave(true, pending?.forceOverwrite ?? false);
      }
    } catch (err) {
      setError(String(err));
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/65 backdrop-blur-[2px] p-4">
      <div className="flex h-[86vh] w-full max-w-5xl flex-col rounded-lg border bg-surface shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between border-b px-4 py-2.5">
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-mono text-xs font-semibold truncate">
              {path}
            </span>
            <span className="rounded border border-border bg-surface-elevated px-1.5 py-0.5 font-mono text-[10px] text-muted">
              {langInfo.label}
            </span>
            {!createdOnce && (
              <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-400">
                New File
              </span>
            )}
            {isReadOnly && (
              <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-400">
                Read-Only (Truncated)
              </span>
            )}
            {createdOnce && !isReadOnly && isDirty && (
              <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-400">
                Modified
              </span>
            )}
            {useSudo && (
              <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] text-rose-700 dark:text-rose-400">
                sudo
              </span>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setTab("edit")}
              className={cn(
                "rounded px-2 py-1 text-xs cursor-pointer",
                tab === "edit"
                  ? "bg-surface-elevated text-foreground font-medium"
                  : "text-muted hover:text-foreground"
              )}
            >
              <Eye className="inline h-3.5 w-3.5 mr-1" />
              Edit
            </button>
            <button
              type="button"
              onClick={() => void openDiffTab()}
              className={cn(
                "rounded px-2 py-1 text-xs cursor-pointer",
                tab === "diff"
                  ? "bg-surface-elevated text-foreground font-medium"
                  : "text-muted hover:text-foreground"
              )}
            >
              <FileDiff className="inline h-3.5 w-3.5 mr-1" />
              Diff
            </button>
            <button
              type="button"
              onClick={() => setTab("snapshots")}
              className={cn(
                "rounded px-2 py-1 text-xs cursor-pointer",
                tab === "snapshots"
                  ? "bg-surface-elevated text-foreground font-medium"
                  : "text-muted hover:text-foreground"
              )}
            >
              <History className="inline h-3.5 w-3.5 mr-1" />
              Snapshots ({snapshots.length})
            </button>
            <button
              type="button"
              onClick={requestClose}
              className="ml-2 rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
              title="Close editor"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Unsaved Changes Guard Banner */}
        {confirmDiscard && (
          <div className="flex items-center justify-between gap-3 border-b bg-amber-500/15 px-4 py-2 text-xs">
            <span className="flex items-center gap-2 text-amber-200 font-medium">
              <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
              You have unsaved changes in <code className="font-mono">{path}</code>. Discard them?
            </span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setConfirmDiscard(false)}
                className="rounded border bg-surface px-2.5 py-1 text-xs text-foreground hover:bg-surface-elevated cursor-pointer"
              >
                Keep Editing
              </button>
              <button
                type="button"
                onClick={onClose}
                className="rounded bg-rose-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-rose-500 cursor-pointer"
              >
                Discard & Close
              </button>
            </div>
          </div>
        )}

        {/* Sudo Prompt Bar */}
        {sudoPrompt && (
          <div className="flex items-center gap-2 border-b bg-rose-500/10 px-4 py-2 text-xs">
            <KeyRound className="h-4 w-4 text-rose-400 shrink-0" />
            <span className="text-rose-300">
              Sudo password for{" "}
              <code className="font-mono text-rose-200">{session.user}</code>{" "}
              (kept in zeroized RAM for 10m):
            </span>
            <input
              type="password"
              value={sudoInput}
              onChange={(e) => setSudoInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void unlockAndSave();
              }}
              placeholder={`password for ${session.user}`}
              autoFocus
              className="w-44 rounded border bg-background px-2 py-1 font-mono text-xs outline-none focus:border-rose-500"
            />
            <button
              type="button"
              onClick={() => void unlockAndSave()}
              className="rounded bg-rose-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-rose-500 cursor-pointer"
            >
              Unlock & Save via sudo
            </button>
          </div>
        )}

        {/* Banners */}
        {invalidUtf8Warning && (
          <div className="flex items-center gap-2 border-b bg-amber-500/10 px-4 py-1.5 text-xs text-amber-300">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span>
              Non-UTF-8 characters were replaced with  when loading this file.
              Saving will convert it to UTF-8.
            </span>
          </div>
        )}
        {conflictPrompt && (
          <div className="flex items-center justify-between gap-3 border-b bg-amber-500/15 px-4 py-2 text-xs">
            <span className="flex items-center gap-2 text-amber-200">
              <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
              <span>{conflictPrompt}</span>
            </span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void reloadLatestFromServer()}
                className="rounded border bg-surface px-2.5 py-1 text-xs text-foreground hover:bg-surface-elevated cursor-pointer"
              >
                Reload Latest
              </button>
              <button
                type="button"
                onClick={() => void performSave(useSudo, true)}
                className="rounded bg-amber-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-amber-500 cursor-pointer"
              >
                Overwrite Anyway
              </button>
            </div>
          </div>
        )}
        {isReadOnly && (
          <div className="flex items-center gap-2 border-b bg-amber-500/10 px-4 py-1.5 text-xs text-amber-700 dark:text-amber-300">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              Large file preview (
              {truncatedBytes ? formatBytes(truncatedBytes) : "> 1 MB"}
              ): only the first 1 MB was loaded. Editing and saving are disabled
              to prevent silently truncating the remote file — use Download or
              Quick Look tail instead.
            </span>
          </div>
        )}
        {error && (
          <div className="flex items-start gap-2 border-b bg-rose-500/10 px-4 py-1.5 text-xs text-rose-400 font-mono select-text">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 mt-0.5" />
            <span className="break-words">{error}</span>
          </div>
        )}
        {savedBanner && (
          <div className="flex items-center justify-between border-b bg-emerald-500/10 px-4 py-1.5 text-xs text-emerald-400">
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5" />
              {savedBanner}
            </span>
            {hooks.length > 0 && (
              <div className="flex items-center gap-1.5">
                {hooks.map((h) => (
                  <button
                    key={h.id}
                    type="button"
                    onClick={() => void runHook(h)}
                    className="flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] hover:bg-emerald-500/25 cursor-pointer"
                  >
                    <Play className="h-3 w-3" />
                    {h.label} ({h.command})
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Main CodeMirror 6 / Diff / Snapshots Area */}
        <div className="flex-1 min-h-0 overflow-hidden bg-background">
          {tab === "edit" && (
            <div className="h-full w-full overflow-auto select-text text-xs">
              <CodeMirror
                value={content}
                height="100%"
                editable={!isReadOnly}
                readOnly={isReadOnly}
                className="h-full font-mono text-xs"
                theme={theme === "dark" ? oneDark : "light"}
                extensions={langInfo.extensions}
                onChange={(val) => {
                  if (!isReadOnly) setContent(val);
                }}
                basicSetup={{
                  lineNumbers: true,
                  foldGutter: true,
                  highlightActiveLine: true,
                  bracketMatching: true,
                  closeBrackets: true,
                  searchKeymap: true,
                  tabSize: 2,
                }}
              />
            </div>
          )}

          {tab === "diff" && diff && (
            <div className="h-full overflow-auto p-3 font-mono text-xs select-text">
              <div className="mb-2 flex items-center gap-3 text-[11px] text-muted tabular-nums">
                <span className="text-emerald-400">+{diff.added} added</span>
                <span className="text-rose-400">-{diff.removed} removed</span>
                <span>{diff.unchanged} unchanged</span>
              </div>
              <div className="rounded border overflow-hidden">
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
                    <span className="w-8 shrink-0 text-right pr-2 opacity-50 tabular-nums">
                      {line.old_line ?? ""}
                    </span>
                    <span className="w-8 shrink-0 text-right pr-2 opacity-50 tabular-nums">
                      {line.new_line ?? ""}
                    </span>
                    <span className="w-4 shrink-0">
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
            </div>
          )}

          {tab === "snapshots" && (
            <div className="h-full overflow-auto p-4 space-y-2 text-xs">
              {snapshots.length === 0 ? (
                <p className="text-muted">
                  No snapshots recorded yet. Every save automatically creates a
                  pre-write rollback snapshot.
                </p>
              ) : (
                snapshots.map((snap) => (
                  <div
                    key={snap.id}
                    className="flex items-center justify-between rounded-md border bg-surface px-3 py-2"
                  >
                    <div className="space-y-0.5">
                      <div className="font-mono text-[11px] text-foreground">
                        {new Date(snap.created_at).toLocaleString()} ·{" "}
                        <span className="text-primary">{snap.actor}</span>
                      </div>
                      <div className="font-mono text-[10px] text-muted">
                        sha256:{snap.sha256.slice(0, 16)} · {formatBytes(snap.size_bytes)}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => void handleRollback(snap.id)}
                      className="flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-400 hover:bg-amber-500/20 cursor-pointer"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      1-Click Rollback
                    </button>
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        {hookOutput && (
          <pre className="max-h-28 overflow-auto border-t bg-surface-elevated/60 px-4 py-2 font-mono text-[11px] text-foreground select-text">
            {hookOutput}
          </pre>
        )}

        {/* Footer */}
        <div className="flex items-center justify-between border-t bg-surface-elevated/40 px-4 py-2.5 text-xs">
          <div className="flex items-center gap-4">
            <label className="flex items-center gap-2 text-muted cursor-pointer">
              <input
                type="checkbox"
                checked={useSudo}
                onChange={(e) => setUseSudo(e.target.checked)}
              />
              <span>Save as root (sudo)</span>
            </label>
            <span className="hidden sm:inline font-mono text-[10px] text-muted">
              {lineCount} lines · {usesCrlf ? "CRLF" : "LF"} · Ctrl+F search · Ctrl+S save
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void openDiffTab()}
              disabled={!isDirty}
              className="rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground disabled:opacity-40 cursor-pointer"
            >
              Preview Diff
            </button>
            <button
              type="button"
              disabled={isReadOnly || saving || !isDirty}
              onClick={() => void performSave(useSudo)}
              className="flex items-center gap-1.5 rounded-md bg-primary px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-40 cursor-pointer"
            >
              <Save className="h-3.5 w-3.5" />
              {isReadOnly
                ? "Read-Only"
                : createdOnce
                  ? "Save & Snapshot"
                  : "Create & Save"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
