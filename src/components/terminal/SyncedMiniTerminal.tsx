import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Terminal as XTerm } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import {
  BookmarkPlus,
  Command,
  FolderSync,
  History,
  Maximize2,
  Minimize2,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCw,
  Search,
  Sparkles,
  Terminal,
  Trash2,
  X,
} from "lucide-react";

import {
  deleteCommandSnippet,
  getShellHistory,
  listCommandSnippets,
  onPtyClosed,
  onPtyData,
  ptyClose,
  ptyOpen,
  ptyResize,
  ptyWrite,
  saveCommandSnippet,
  type CommandSnippet,
  type SessionSummary,
  type ShellHistoryResponse,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";

interface SyncedMiniTerminalProps {
  session: SessionSummary;
  mode?: "docked" | "full";
  onExpand?: () => void;
  onDock?: () => void;
  onClose: () => void;
}

type SidePanelTab = "history" | "quick" | "snippets";

const QUICK_OPS_GROUPS: {
  category: string;
  items: { label: string; command: string }[];
}[] = [
  {
    category: "System & Disk",
    items: [
      { label: "Disk usage (human)", command: "df -hT" },
      { label: "Memory & Swap", command: "free -h" },
      {
        label: "Largest dirs in current folder",
        command: "du -sh ./* 2>/dev/null | sort -hr | head -n 20",
      },
      { label: "Uptime & load", command: "uptime && who" },
    ],
  },
  {
    category: "Services & Logs",
    items: [
      { label: "Failed systemd units", command: "systemctl --failed" },
      { label: "Recent errors (journald)", command: "journalctl -p err -n 50 --no-pager" },
      { label: "Live syslog / journal tail", command: "journalctl -f -n 60" },
      { label: "Recent OOM kills", command: "dmesg -T | grep -iE 'oom|killed process' | tail -n 20" },
    ],
  },
  {
    category: "Docker",
    items: [
      {
        label: "Container status table",
        command: "docker ps -a --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}'",
      },
      { label: "Live resource stats", command: "docker stats --no-stream" },
      { label: "Docker disk usage", command: "docker system df" },
      { label: "Compose services", command: "docker compose ps" },
    ],
  },
  {
    category: "Network & Processes",
    items: [
      { label: "Listening sockets", command: "ss -tulpn" },
      { label: "Top CPU processes", command: "ps aux --sort=-%cpu | head -n 20" },
      { label: "Top RAM processes", command: "ps aux --sort=-%mem | head -n 20" },
    ],
  },
];

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function SyncedMiniTerminal({
  session,
  mode = "docked",
  onExpand,
  onDock,
  onClose,
}: SyncedMiniTerminalProps) {
  const { pendingTerminalCmd, clearPendingTerminalCmd } = useWorkspaceStore();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const restartingRef = useRef(false);
  const dragCleanupRef = useRef<(() => void) | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [exited, setExited] = useState(false);
  const [ptyReady, setPtyReady] = useState(false);
  const [heightPx, setHeightPx] = useState(260);
  const [clipToast, setClipToast] = useState<string | null>(null);
  const clipToastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const flashClipToast = useCallback((msg: string) => {
    setClipToast(msg);
    if (clipToastTimerRef.current) clearTimeout(clipToastTimerRef.current);
    clipToastTimerRef.current = setTimeout(() => setClipToast(null), 1500);
  }, []);

  const copySelectionToClipboard = useCallback(
    async (term: XTerm): Promise<boolean> => {
      const sel = term.getSelection();
      if (!sel) return false;
      try {
        await navigator.clipboard.writeText(sel);
      } catch {
        // Fallback for restricted clipboard contexts
        const ta = document.createElement("textarea");
        ta.value = sel;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      term.clearSelection();
      term.focus();
      flashClipToast("Copied");
      return true;
    },
    [flashClipToast]
  );

  const pasteClipboardToTerminal = useCallback(
    async (term: XTerm): Promise<void> => {
      try {
        const text = await navigator.clipboard.readText();
        if (text) {
          term.paste(text);
          flashClipToast("Pasted");
        }
      } catch {
        flashClipToast("Press Ctrl+V to paste");
      } finally {
        term.focus();
      }
    },
    [flashClipToast]
  );

  // Collapsible Command Center sidebar (expanded by default in full-tab mode)
  const [showPanel, setShowPanel] = useState(mode === "full");
  const [panelTab, setPanelTab] = useState<SidePanelTab>("history");
  const [historyMode, setHistoryMode] = useState<"recent" | "top">("recent");
  const [filterText, setFilterText] = useState("");

  const [shellHistory, setShellHistory] = useState<ShellHistoryResponse | null>(
    null
  );
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const [snippets, setSnippets] = useState<CommandSnippet[]>([]);
  const [snippetFormOpen, setSnippetFormOpen] = useState(false);
  const [snipLabel, setSnipLabel] = useState("");
  const [snipCmd, setSnipCmd] = useState("");
  const [snipCat, setSnipCat] = useState("general");
  const [snipError, setSnipError] = useState<string | null>(null);

  const isProdOrLocked =
    session.environment === "prod" || session.environment === "locked";

  useEffect(() => {
    setShowPanel(mode === "full");
  }, [mode]);

  useEffect(() => {
    return () => {
      if (dragCleanupRef.current) {
        dragCleanupRef.current();
        dragCleanupRef.current = null;
      }
      if (clipToastTimerRef.current) {
        clearTimeout(clipToastTimerRef.current);
        clipToastTimerRef.current = null;
      }
    };
  }, []);

  const loadHistory = useCallback(async () => {
    if (session.sftp_only) return;
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const data = await getShellHistory(session.session_id);
      setShellHistory(data);
    } catch (err) {
      setHistoryError(String(err));
    } finally {
      setHistoryLoading(false);
    }
  }, [session.session_id, session.sftp_only]);

  const loadSnippets = useCallback(async () => {
    try {
      const list = await listCommandSnippets();
      setSnippets(list);
    } catch {
      // ignore snippet read errors in non-Tauri preview
    }
  }, []);

  useEffect(() => {
    setShellHistory(null);
    void loadSnippets();
  }, [session.session_id, loadSnippets]);

  useEffect(() => {
    if (showPanel && panelTab === "history" && !shellHistory && !historyLoading) {
      void loadHistory();
    }
  }, [showPanel, panelTab, shellHistory, historyLoading, loadHistory]);

  // Reflow xterm when side panel toggles or mode switches
  useEffect(() => {
    const id = requestAnimationFrame(() => {
      try {
        fitRef.current?.fit();
        if (termRef.current) {
          void ptyResize(
            session.session_id,
            termRef.current.cols,
            termRef.current.rows
          );
        }
      } catch {
        // ignore unmounted fit
      }
    });
    return () => cancelAnimationFrame(id);
  }, [showPanel, mode, session.session_id]);

  useEffect(() => {
    if (!containerRef.current || session.sftp_only) return;
    setError(null);
    setExited(false);
    setPtyReady(false);

    const term = new XTerm({
      fontFamily: '"JetBrains Mono", monospace',
      fontSize: 12,
      cursorBlink: true,
      rightClickSelectsWord: false,
      theme: {
        background: "#0b0d12",
        foreground: "#e6edf3",
        cursor: "#34d399",
      },
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(containerRef.current);
    fitAddon.fit();
    termRef.current = term;
    fitRef.current = fitAddon;

    // Ergonomic Copy/Paste keyboard handling (Windows Terminal / VS Code style):
    // - Ctrl+C / Cmd+C copies when text is selected, otherwise sends SIGINT (^C)
    // - Ctrl+Shift+C / Ctrl+Insert always copies selection
    // - Ctrl+V / Cmd+V lets native WebView2 paste event flow to xterm (no permission popup, bracketed paste!)
    // - Ctrl+Shift+V / Shift+Insert reads clipboard & pastes via term.paste()
    term.attachCustomKeyEventHandler((ev) => {
      const key = ev.key.toLowerCase();
      const mod = ev.ctrlKey || ev.metaKey;

      // Ctrl+C / Cmd+C with active selection -> Copy (without sending ^C)
      if (mod && !ev.altKey && !ev.shiftKey && key === "c") {
        if (term.hasSelection()) {
          if (ev.type === "keydown") {
            ev.preventDefault();
            void copySelectionToClipboard(term);
          }
          return false;
        }
        // On macOS Cmd+C shouldn't send ^C; on Windows/Linux Ctrl+C without selection sends SIGINT
        return !ev.metaKey;
      }

      // Ctrl+Shift+C or Ctrl+Insert -> Always Copy selection
      if (
        (ev.ctrlKey && ev.shiftKey && !ev.altKey && key === "c") ||
        (ev.ctrlKey && !ev.shiftKey && !ev.altKey && ev.key === "Insert")
      ) {
        if (ev.type === "keydown") {
          ev.preventDefault();
          void copySelectionToClipboard(term);
        }
        return false;
      }

      // Ctrl+V / Cmd+V -> Let browser/WebView2 fire native `paste` into xterm's textarea
      if (mod && !ev.altKey && !ev.shiftKey && key === "v") {
        return false;
      }

      // Ctrl+Shift+V or Shift+Insert -> Explicit clipboard paste
      if (
        (ev.ctrlKey && ev.shiftKey && !ev.altKey && key === "v") ||
        (!ev.ctrlKey && ev.shiftKey && !ev.altKey && ev.key === "Insert")
      ) {
        if (ev.type === "keydown") {
          ev.preventDefault();
          void pasteClipboardToTerminal(term);
        }
        return false;
      }

      return true;
    });

    let unlistenData: (() => void) | null = null;
    let unlistenClosed: (() => void) | null = null;
    let disposed = false;

    void (async () => {
      try {
        const fnData = await onPtyData(session.session_id, (chunkB64) => {
          if (disposed) return;
          try {
            term.write(base64ToBytes(chunkB64));
          } catch {
            term.write(chunkB64);
          }
        });
        if (disposed) {
          fnData();
          return;
        }
        unlistenData = fnData;

        const fnClosed = await onPtyClosed(session.session_id, () => {
          if (disposed) return;
          setExited(true);
          setPtyReady(false);
          term.write(
            "\r\n\x1b[33m[Shell exited — click Restart to open a new shell]\x1b[0m\r\n"
          );
        });
        if (disposed) {
          fnClosed();
          return;
        }
        unlistenClosed = fnClosed;

        const scrollbackB64 = await ptyOpen(
          session.session_id,
          term.cols,
          term.rows,
          false
        );
        if (!disposed) {
          if (scrollbackB64) {
            try {
              term.write(base64ToBytes(scrollbackB64));
            } catch {
              // ignore malformed scrollback
            }
          }
          setPtyReady(true);
          if (mode === "full") {
            term.focus();
          }
        }
      } catch (err) {
        if (!disposed) setError(String(err));
      }
    })();

    const dataSub = term.onData((data) => {
      void ptyWrite(session.session_id, data);
    });

    let resizeTimer: ReturnType<typeof setTimeout> | null = null;
    const ro = new ResizeObserver(() => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (disposed) return;
        try {
          fitAddon.fit();
          void ptyResize(session.session_id, term.cols, term.rows);
        } catch {
          // ignore resize on unmounted element
        }
      }, 50);
    });
    ro.observe(containerRef.current);

    return () => {
      disposed = true;
      if (resizeTimer) clearTimeout(resizeTimer);
      ro.disconnect();
      dataSub.dispose();
      if (unlistenData) unlistenData();
      if (unlistenClosed) unlistenClosed();
      termRef.current = null;
      fitRef.current = null;
      term.dispose();
    };
  }, [session.session_id, session.sftp_only]);

  useEffect(() => {
    if (!pendingTerminalCmd) return;
    if (pendingTerminalCmd.sessionId !== session.session_id) return;
    const term = termRef.current;
    if (!term) return;

    if (exited) {
      if (restartingRef.current) return;
      restartingRef.current = true;
      const cmdToRun = pendingTerminalCmd;
      setError(null);
      void ptyOpen(session.session_id, term.cols, term.rows, true)
        .then(() => {
          setExited(false);
          setPtyReady(true);
          void ptyWrite(session.session_id, cmdToRun.command);
          clearPendingTerminalCmd(cmdToRun.seq);
          termRef.current?.focus();
        })
        .catch((err) => {
          setError(String(err));
          clearPendingTerminalCmd(cmdToRun.seq);
        })
        .finally(() => {
          restartingRef.current = false;
        });
      return;
    }

    if (!ptyReady) return;
    void ptyWrite(session.session_id, pendingTerminalCmd.command);
    clearPendingTerminalCmd(pendingTerminalCmd.seq);
    term.focus();
  }, [
    ptyReady,
    exited,
    pendingTerminalCmd,
    session.session_id,
    clearPendingTerminalCmd,
  ]);

  const sendToPrompt = (command: string, executeNow = false) => {
    const clean = command.trim();
    if (!clean) return;
    const payload = executeNow && !isProdOrLocked ? `${clean}\n` : clean;
    void ptyWrite(session.session_id, payload);
    termRef.current?.focus();
  };

  const prefillSnippet = (command: string) => {
    setSnipCmd(command);
    setSnipLabel(command.split(/\s+/).slice(0, 3).join(" "));
    setSnipCat("custom");
    setSnippetFormOpen(true);
    setPanelTab("snippets");
  };

  const handleSaveSnippet = async () => {
    setSnipError(null);
    if (!snipLabel.trim() || !snipCmd.trim()) {
      setSnipError("Label and command are required.");
      return;
    }
    try {
      await saveCommandSnippet({
        label: snipLabel.trim(),
        command: snipCmd.trim(),
        category: snipCat.trim() || "general",
      });
      setSnipLabel("");
      setSnipCmd("");
      setSnippetFormOpen(false);
      await loadSnippets();
    } catch (err) {
      setSnipError(String(err));
    }
  };

  const handleDeleteSnippet = async (id: string) => {
    try {
      await deleteCommandSnippet(id);
      await loadSnippets();
    } catch (err) {
      setSnipError(String(err));
    }
  };

  const syncCwd = () => {
    const escaped = `'${session.cwd.replace(/'/g, "'\\''")}'`;
    void ptyWrite(session.session_id, `cd ${escaped}\n`);
    termRef.current?.focus();
  };

  const restartShell = async () => {
    const term = termRef.current;
    if (!term) return;
    setError(null);
    setExited(false);
    try {
      await ptyOpen(session.session_id, term.cols, term.rows, true);
      setPtyReady(true);
      term.focus();
    } catch (err) {
      setError(String(err));
    }
  };

  const killShell = async () => {
    try {
      await ptyClose(session.session_id);
    } finally {
      onClose();
    }
  };

  const startDragResize = (e: React.MouseEvent) => {
    if (mode !== "docked") return;
    e.preventDefault();
    if (dragCleanupRef.current) {
      dragCleanupRef.current();
    }
    const startY = e.clientY;
    const startH = heightPx;
    const maxH = Math.max(260, Math.floor(window.innerHeight * 0.85));
    const onMove = (ev: MouseEvent) => {
      const next = Math.min(maxH, Math.max(140, startH + (startY - ev.clientY)));
      setHeightPx(next);
    };
    const cleanup = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      if (dragCleanupRef.current === cleanup) {
        dragCleanupRef.current = null;
      }
    };
    const onUp = () => {
      cleanup();
      try {
        fitRef.current?.fit();
        if (termRef.current) {
          void ptyResize(
            session.session_id,
            termRef.current.cols,
            termRef.current.rows
          );
        }
      } catch {
        // ignore
      }
    };
    dragCleanupRef.current = cleanup;
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const q = filterText.trim().toLowerCase();
  const filteredRecent = useMemo(
    () =>
      (shellHistory?.recent ?? []).filter(
        (cmd) => !q || cmd.toLowerCase().includes(q)
      ),
    [shellHistory, q]
  );
  const filteredTop = useMemo(
    () =>
      (shellHistory?.top_used ?? []).filter(
        (item) => !q || item.command.toLowerCase().includes(q)
      ),
    [shellHistory, q]
  );
  const filteredSnippets = useMemo(
    () =>
      snippets.filter(
        (s) =>
          !q ||
          s.label.toLowerCase().includes(q) ||
          s.command.toLowerCase().includes(q) ||
          s.category.toLowerCase().includes(q)
      ),
    [snippets, q]
  );

  return (
    <div
      style={mode === "docked" ? { height: `${heightPx}px` } : undefined}
      className={cn(
        "flex flex-col bg-[#0b0d12]",
        mode === "full" ? "min-h-0 flex-1 overflow-hidden" : "shrink-0 border-t"
      )}
    >
      {/* Top Drag Handle (docked mode; double-click resets height) */}
      {mode === "docked" && (
        <div
          onMouseDown={startDragResize}
          onDoubleClick={() => setHeightPx(260)}
          className="h-1.5 w-full cursor-ns-resize bg-transparent hover:bg-primary/50 transition-colors"
          title="Drag to resize terminal (double-click to reset)"
        />
      )}

      {/* Header Bar */}
      <div className="flex h-8 shrink-0 items-center justify-between border-b bg-surface px-3 text-[11px] text-muted">
        <div className="flex items-center gap-2 min-w-0">
          <Terminal className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span className="font-mono text-foreground truncate">
            {session.user}@{session.host_alias}
          </span>
          <span className="hidden sm:inline text-[10px]">
            {exited
              ? "(shell exited)"
              : "(Right-click: copy/paste · Ctrl+C: copy selection)"}
          </span>
          {clipToast && (
            <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
              {clipToast}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {!session.sftp_only && exited && (
            <button
              type="button"
              onClick={() => void restartShell()}
              className="flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/25 cursor-pointer"
            >
              <RotateCw className="h-3 w-3" />
              Restart
            </button>
          )}
          {!session.sftp_only && !exited && (
            <button
              type="button"
              onClick={syncCwd}
              className="hidden md:flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] hover:bg-surface-elevated hover:text-foreground cursor-pointer"
              title={`cd to ${session.cwd}`}
            >
              <FolderSync className="h-3 w-3" />
              cd {session.cwd}
            </button>
          )}
          {!session.sftp_only && (
            <button
              type="button"
              onClick={() => setShowPanel((v) => !v)}
              className={cn(
                "flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-medium cursor-pointer transition-colors",
                showPanel
                  ? "border-ai/45 bg-ai/12 text-ai"
                  : "text-muted hover:bg-surface-elevated hover:text-foreground"
              )}
              title="Toggle History, Quick Ops & Saved Snippets"
            >
              <History className="h-3 w-3" />
              <span>History &amp; Snippets</span>
            </button>
          )}
          {mode === "docked" && onExpand && !session.sftp_only && (
            <button
              type="button"
              onClick={onExpand}
              className="flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] hover:bg-surface-elevated hover:text-foreground cursor-pointer"
              title="Expand to full-screen Terminal tab"
            >
              <Maximize2 className="h-3 w-3" />
              <span className="hidden sm:inline">Expand</span>
            </button>
          )}
          {mode === "full" && onDock && (
            <button
              type="button"
              onClick={onDock}
              className="flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] hover:bg-surface-elevated hover:text-foreground cursor-pointer"
              title="Dock terminal to bottom panel"
            >
              <Minimize2 className="h-3 w-3" />
              <span className="hidden sm:inline">Dock</span>
            </button>
          )}
          {!session.sftp_only && (
            <button
              type="button"
              onClick={() => void killShell()}
              className="rounded p-1 text-muted hover:bg-rose-500/15 hover:text-rose-500 cursor-pointer"
              title="Terminate remote shell"
            >
              <Power className="h-3.5 w-3.5" />
            </button>
          )}
          {mode === "docked" && (
            <button
              type="button"
              onClick={onClose}
              className="rounded p-1 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
              title="Hide panel (keeps shell running)"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Main Split: xterm + optional History/Snippets Drawer */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {session.sftp_only ? (
            <div className="flex flex-1 items-center justify-center font-mono text-xs text-amber-400">
              Interactive shell unavailable: server is in SFTP-only mode.
            </div>
          ) : error ? (
            <div className="p-3 font-mono text-xs text-rose-400">{error}</div>
          ) : (
            <div
              ref={containerRef}
              onContextMenu={(e) => {
                // Suppress WebView2 browser context menu; PuTTY / Windows Terminal behavior:
                // right-click with selection -> copy, right-click without selection -> paste
                e.preventDefault();
                e.stopPropagation();
                const term = termRef.current;
                if (!term) return;
                if (term.hasSelection()) {
                  void copySelectionToClipboard(term);
                } else {
                  void pasteClipboardToTerminal(term);
                }
              }}
              className="min-h-0 flex-1 p-1.5"
            />
          )}
        </div>

        {showPanel && !session.sftp_only && (
          <aside className="flex min-h-0 w-80 xl:w-96 shrink-0 flex-col border-l bg-surface text-xs">
            {/* Sub-tabs + Search */}
            <div className="space-y-2 border-b p-2.5">
              <div className="grid grid-cols-3 gap-1 rounded-md border bg-background p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setPanelTab("history")}
                  className={cn(
                    "flex items-center justify-center gap-1 rounded py-1 font-medium cursor-pointer",
                    panelTab === "history"
                      ? "bg-surface-elevated text-foreground"
                      : "text-muted hover:text-foreground"
                  )}
                >
                  <History className="h-3 w-3" />
                  History
                </button>
                <button
                  type="button"
                  onClick={() => setPanelTab("quick")}
                  className={cn(
                    "flex items-center justify-center gap-1 rounded py-1 font-medium cursor-pointer",
                    panelTab === "quick"
                      ? "bg-surface-elevated text-foreground"
                      : "text-muted hover:text-foreground"
                  )}
                >
                  <Sparkles className="h-3 w-3" />
                  Quick Ops
                </button>
                <button
                  type="button"
                  onClick={() => setPanelTab("snippets")}
                  className={cn(
                    "flex items-center justify-center gap-1 rounded py-1 font-medium cursor-pointer",
                    panelTab === "snippets"
                      ? "bg-surface-elevated text-foreground"
                      : "text-muted hover:text-foreground"
                  )}
                >
                  <Command className="h-3 w-3" />
                  Snippets ({snippets.length})
                </button>
              </div>

              <div className="relative flex items-center">
                <Search className="pointer-events-none absolute left-2 h-3 w-3 text-muted" />
                <input
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder="Filter commands..."
                  className="w-full rounded border bg-background pl-6 pr-6 py-1 font-mono text-[11px] outline-none focus:border-primary"
                />
                {filterText && (
                  <button
                    type="button"
                    onClick={() => setFilterText("")}
                    className="absolute right-1.5 text-muted hover:text-foreground cursor-pointer"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            </div>

            {/* Body */}
            <div className="min-h-0 flex-1 overflow-y-auto p-2.5 space-y-2">
              {panelTab === "history" && (
                <>
                  <div className="flex items-center justify-between text-[10px]">
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => setHistoryMode("recent")}
                        className={cn(
                          "rounded border px-2 py-0.5 font-mono cursor-pointer",
                          historyMode === "recent"
                            ? "border-primary bg-primary/15 text-primary font-semibold"
                            : "text-muted hover:text-foreground"
                        )}
                      >
                        Recent ({filteredRecent.length})
                      </button>
                      <button
                        type="button"
                        onClick={() => setHistoryMode("top")}
                        className={cn(
                          "rounded border px-2 py-0.5 font-mono cursor-pointer",
                          historyMode === "top"
                            ? "border-primary bg-primary/15 text-primary font-semibold"
                            : "text-muted hover:text-foreground"
                        )}
                      >
                        Most Used ({filteredTop.length})
                      </button>
                    </div>
                    <button
                      type="button"
                      disabled={historyLoading}
                      onClick={() => void loadHistory()}
                      className="flex items-center gap-1 rounded border px-1.5 py-0.5 text-muted hover:text-foreground cursor-pointer disabled:opacity-50"
                      title="Reload remote shell history"
                    >
                      <RefreshCw
                        className={cn("h-3 w-3", historyLoading && "animate-spin")}
                      />
                    </button>
                  </div>

                  {historyError && (
                    <div className="rounded border border-rose-500/40 bg-rose-500/10 p-2 font-mono text-[10px] text-rose-700 dark:text-rose-400">
                      {historyError}
                    </div>
                  )}

                  {historyLoading && !shellHistory ? (
                    <div className="py-6 text-center text-[11px] text-muted">
                      Reading shell history (secret-filtered)...
                    </div>
                  ) : historyMode === "recent" ? (
                    filteredRecent.length === 0 ? (
                      <div className="py-6 text-center text-[11px] text-muted">
                        No recent commands found in remote shell history.
                      </div>
                    ) : (
                      <div className="space-y-1">
                        {filteredRecent.map((cmd, idx) => (
                          <div
                            key={`${cmd}-${idx}`}
                            className="group flex items-center justify-between gap-1.5 rounded border bg-background/70 px-2 py-1.5 hover:border-primary/50"
                          >
                            <button
                              type="button"
                              onClick={() => sendToPrompt(cmd, false)}
                              className="min-w-0 flex-1 text-left font-mono text-[11px] text-foreground truncate cursor-pointer"
                              title={`Click to paste into prompt: ${cmd}`}
                            >
                              {cmd}
                            </button>
                            <div className="flex items-center gap-0.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => prefillSnippet(cmd)}
                                className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
                                title="Save as reusable snippet"
                              >
                                <BookmarkPlus className="h-3 w-3" />
                              </button>
                              {!isProdOrLocked && (
                                <button
                                  type="button"
                                  onClick={() => sendToPrompt(cmd, true)}
                                  className="rounded p-1 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"
                                  title="Run immediately"
                                >
                                  <Play className="h-3 w-3" />
                                </button>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )
                  ) : filteredTop.length === 0 ? (
                    <div className="py-6 text-center text-[11px] text-muted">
                      No frequent commands found yet.
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {filteredTop.map((item) => (
                        <div
                          key={item.command}
                          className="group flex items-center justify-between gap-1.5 rounded border bg-background/70 px-2 py-1.5 hover:border-primary/50"
                        >
                          <button
                            type="button"
                            onClick={() => sendToPrompt(item.command, false)}
                            className="min-w-0 flex-1 text-left font-mono text-[11px] text-foreground truncate cursor-pointer"
                            title={`Click to paste (${item.count}x): ${item.command}`}
                          >
                            {item.command}
                          </button>
                          <span className="shrink-0 rounded bg-surface-elevated px-1.5 py-0.5 font-mono text-[9px] text-muted tabular-nums">
                            {item.count}×
                          </span>
                          <button
                            type="button"
                            onClick={() => prefillSnippet(item.command)}
                            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
                            title="Save as reusable snippet"
                          >
                            <BookmarkPlus className="h-3 w-3" />
                          </button>
                          {!isProdOrLocked && (
                            <button
                              type="button"
                              onClick={() => sendToPrompt(item.command, true)}
                              className="rounded p-1 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"
                              title="Run immediately"
                            >
                              <Play className="h-3 w-3" />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </>
              )}

              {panelTab === "quick" && (
                <div className="space-y-3">
                  {QUICK_OPS_GROUPS.map((grp) => {
                    const matched = grp.items.filter(
                      (it) =>
                        !q ||
                        it.label.toLowerCase().includes(q) ||
                        it.command.toLowerCase().includes(q)
                    );
                    if (matched.length === 0) return null;
                    return (
                      <div key={grp.category} className="space-y-1">
                        <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                          {grp.category}
                        </div>
                        {matched.map((it) => (
                          <div
                            key={it.command}
                            className="flex items-center justify-between gap-1.5 rounded border bg-background/70 px-2 py-1.5 hover:border-primary/50"
                          >
                            <button
                              type="button"
                              onClick={() => sendToPrompt(it.command, false)}
                              className="min-w-0 flex-1 text-left cursor-pointer"
                              title={`Paste: ${it.command}`}
                            >
                              <div className="text-[11px] font-medium text-foreground truncate">
                                {it.label}
                              </div>
                              <div className="font-mono text-[10px] text-muted truncate">
                                {it.command}
                              </div>
                            </button>
                            <button
                              type="button"
                              onClick={() => prefillSnippet(it.command)}
                              className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer shrink-0"
                              title="Save to custom Snippets"
                            >
                              <BookmarkPlus className="h-3 w-3" />
                            </button>
                            {!isProdOrLocked && (
                              <button
                                type="button"
                                onClick={() => sendToPrompt(it.command, true)}
                                className="rounded p-1 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer shrink-0"
                                title="Run immediately"
                              >
                                <Play className="h-3 w-3" />
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    );
                  })}
                </div>
              )}

              {panelTab === "snippets" && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-muted">
                      Saved globally across all hosts
                    </span>
                    <button
                      type="button"
                      onClick={() => setSnippetFormOpen((v) => !v)}
                      className="flex items-center gap-1 rounded border bg-background px-2 py-0.5 text-[10px] font-medium text-foreground hover:bg-surface-elevated cursor-pointer"
                    >
                      <Plus className="h-3 w-3 text-primary" />
                      {snippetFormOpen ? "Cancel" : "Add Snippet"}
                    </button>
                  </div>

                  {snippetFormOpen && (
                    <div className="space-y-1.5 rounded-md border bg-background p-2">
                      <input
                        value={snipLabel}
                        onChange={(e) => setSnipLabel(e.target.value)}
                        placeholder="Label (e.g. Tail Nginx Error Log)"
                        className="w-full rounded border bg-surface px-2 py-1 text-[11px] outline-none focus:border-primary"
                      />
                      <input
                        value={snipCmd}
                        onChange={(e) => setSnipCmd(e.target.value)}
                        placeholder="Command (e.g. tail -n 100 /var/log/nginx/error.log)"
                        className="w-full rounded border bg-surface px-2 py-1 font-mono text-[11px] outline-none focus:border-primary"
                      />
                      <div className="flex items-center gap-1.5">
                        <input
                          value={snipCat}
                          onChange={(e) => setSnipCat(e.target.value)}
                          placeholder="Category"
                          className="w-28 rounded border bg-surface px-2 py-1 font-mono text-[10px] outline-none focus:border-primary"
                        />
                        <button
                          type="button"
                          onClick={() => void handleSaveSnippet()}
                          className="flex-1 rounded bg-primary px-2 py-1 text-[11px] font-medium text-white hover:opacity-90 cursor-pointer"
                        >
                          Save Snippet
                        </button>
                      </div>
                      {snipError && (
                        <div className="text-[10px] text-rose-500">{snipError}</div>
                      )}
                    </div>
                  )}

                  {filteredSnippets.length === 0 ? (
                    <div className="py-6 text-center text-[11px] text-muted">
                      No saved snippets yet. Click &ldquo;Add Snippet&rdquo; or save one from History.
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {filteredSnippets.map((s) => (
                        <div
                          key={s.id}
                          className="flex items-center justify-between gap-1.5 rounded border bg-background/70 px-2 py-1.5 hover:border-primary/50"
                        >
                          <button
                            type="button"
                            onClick={() => sendToPrompt(s.command, false)}
                            className="min-w-0 flex-1 text-left cursor-pointer"
                            title={`Click to paste: ${s.command}`}
                          >
                            <div className="flex items-center gap-1.5">
                              <span className="text-[11px] font-medium text-foreground truncate">
                                {s.label}
                              </span>
                              <span className="rounded bg-surface-elevated px-1 font-mono text-[9px] text-muted shrink-0">
                                {s.category}
                              </span>
                            </div>
                            <div className="font-mono text-[10px] text-muted truncate">
                              {s.command}
                            </div>
                          </button>
                          <div className="flex items-center gap-0.5 shrink-0">
                            {!isProdOrLocked && (
                              <button
                                type="button"
                                onClick={() => sendToPrompt(s.command, true)}
                                className="rounded p-1 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"
                                title="Run immediately"
                              >
                                <Play className="h-3 w-3" />
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleDeleteSnippet(s.id)}
                              className="rounded p-1 text-muted hover:bg-rose-500/15 hover:text-rose-500 cursor-pointer"
                              title="Delete snippet"
                            >
                              <Trash2 className="h-3 w-3" />
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Safety Footer */}
            <div className="border-t bg-surface-elevated/40 px-2.5 py-1.5 text-[10px] text-muted">
              {isProdOrLocked ? (
                <span className="text-amber-700 dark:text-amber-300 font-medium">
                  STRICT / HUMAN-ONLY safety: click pastes into prompt without Enter.
                </span>
              ) : (
                <span>
                  Click pastes command without Enter · ▶ executes directly.
                </span>
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
