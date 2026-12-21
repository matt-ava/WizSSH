import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  Box,
  ChevronDown,
  Command,
  Cpu,
  Edit3,
  Eye,
  EyeOff,
  Folder,
  KeyRound,
  Lock,
  LogOut,
  MessageSquarePlus,
  Moon,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  ScrollText,
  Search,
  Server,
  ShieldAlert,
  SlidersHorizontal,
  Star,
  Sun,
  Terminal,
  Trash2,
  Unlock,
  X,
  Zap,
} from "lucide-react";

import {
  checkSessionHealth,
  deleteSavedHost,
  getAppInfo,
  getMcpInfo,
  getServerVitals,
  hideSshHost,
  listAuditEvents,
  listBookmarks,
  listHiddenSshHosts,
  listPolicyPresets,
  listSavedHosts,
  listSessions,
  listSshConfigHosts,
  onAiActivity,
  onHitlRequest,
  onHitlResolved,
  onOpenConnectDialog,
  onSessionOpened,
  onTransferProgress,
  openFeedbackIssue,
  removeBookmark,
  revokeSudo,
  setAutoApprove,
  setSessionEnvironment,
  sshDisconnect,
  sshReconnect,
  toggleBreakGlass,
  triggerHitlDemo,
  unhideSshHost,
  type AutoApproveScope,
  type EnvironmentTier,
  type ServerVitals,
  type SshHostConfig,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { ENV_STYLES, formatCountdown, formatMb } from "@/components/shared/envStyles";
import { WizSshLogo } from "@/components/shared/WizSshLogo";
import { ConnectDialog } from "@/components/connect/ConnectDialog";
import { FileExplorer } from "@/components/explorer/FileExplorer";
import { HitlApprovalModal } from "@/components/mcp/HitlApprovalModal";
import { McpSetupModal } from "@/components/mcp/McpSetupModal";
import { PolicyEditorModal } from "@/components/policy/PolicyEditorModal";
import { AuditDrawer } from "@/components/audit/AuditDrawer";
import { CommandPalette } from "@/components/palette/CommandPalette";

// Lazy-load xterm.js mini-terminal & optional Health/Docker views so initial app startup stays ultra-fast
const SyncedMiniTerminal = lazy(() =>
  import("@/components/terminal/SyncedMiniTerminal").then((m) => ({
    default: m.SyncedMiniTerminal,
  }))
);
const ServerHealthView = lazy(() =>
  import("@/components/monitor/ServerHealthView").then((m) => ({
    default: m.ServerHealthView,
  }))
);
const DockerStandaloneView = lazy(() =>
  import("@/components/docker/DockerStandaloneView").then((m) => ({
    default: m.DockerStandaloneView,
  }))
);

const DOCKER_TEST_HOSTS: SshHostConfig[] = [
  {
    alias: "prod-ubuntu-test",
    hostname: "127.0.0.1",
    port: 2221,
    user: "dev",
    identity_file: null,
    proxy_jump: null,
    forward_agent: false,
    inferred_env: "prod",
    is_git_host: false,
    source: "docker-env",
  },
  {
    alias: "dev-alpine-test",
    hostname: "127.0.0.1",
    port: 2222,
    user: "dev",
    identity_file: null,
    proxy_jump: null,
    forward_agent: false,
    inferred_env: "dev",
    is_git_host: false,
    source: "docker-env",
  },
  {
    alias: "sftp-only-test",
    hostname: "127.0.0.1",
    port: 2223,
    user: "sftpuser",
    identity_file: null,
    proxy_jump: null,
    forward_agent: false,
    inferred_env: "staging",
    is_git_host: false,
    source: "docker-env",
  },
];

export function App() {
  const {
    theme,
    appInfo,
    mcpInfo,
    sshHosts,
    hiddenSshHosts,
    savedHosts,
    bookmarks,
    sessions,
    activeSessionId,
    activeWorkspaceTab,
    dirtyEditorSessionId,
    previewEnv,
    aiActivity,
    showTerminal,
    showAuditDrawer,
    toggleTheme,
    setAppInfo,
    setMcpInfo,
    setPresets,
    setSshHosts,
    setHiddenSshHosts,
    setSavedHosts,
    setBookmarks,
    setSessions,
    upsertSession,
    updateSession,
    setSessionDisconnected,
    removeSession,
    setActiveSessionId,
    setActiveWorkspaceTab,
    setDirtyEditorSessionId,
    toggleAiLens,
    setAiActivity,
    setActiveTransfer,
    requestNavigate,
    pushHitlRequest,
    shiftHitlRequest,
    setAuditEvents,
    openConnectModal,
    setShowMcpModal,
    setShowPolicyModal,
    setShowCommandPalette,
    toggleTerminal,
    toggleAuditDrawer,
  } = useWorkspaceStore();

  const [vitals, setVitals] = useState<ServerVitals | null>(null);
  const [showHiddenConfigHosts, setShowHiddenConfigHosts] = useState(false);
  const [hostFilter, setHostFilter] = useState("");
  const [reconnecting, setReconnecting] = useState(false);
  const [reconnectError, setReconnectError] = useState<string | null>(null);
  const [showAutoApproveMenu, setShowAutoApproveMenu] = useState(false);
  const [showBreakGlassMenu, setShowBreakGlassMenu] = useState(false);
  const [autoApproveDraftScope, setAutoApproveDraftScope] =
    useState<AutoApproveScope>("files_only");
  const autoApproveMenuRef = useRef<HTMLDivElement | null>(null);
  const breakGlassMenuRef = useRef<HTMLDivElement | null>(null);
  const sessionMutationSeq = useRef(0);
  const activeSession =
    sessions.find((s) => s.session_id === activeSessionId) ?? null;
  const openPreset = useWorkspaceStore((s) =>
    s.presets.find((p) => p.id === "dev")
  );
  const permanentOpenAutoFiles = Boolean(
    openPreset && !openPreset.require_diff_on_write
  );
  const permanentOpenAutoCmds = Boolean(openPreset?.auto_approve_commands);

  const activeEnv: EnvironmentTier = activeSession?.environment ?? previewEnv;
  const envStyle = ENV_STYLES[activeEnv];

  const refreshAudit = useCallback(() => {
    void listAuditEvents(100).then(setAuditEvents).catch(() => {});
  }, [setAuditEvents]);

  // Sync theme class
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") root.classList.add("dark");
    else root.classList.remove("dark");
  }, [theme]);

  useEffect(() => {
    if (!showAutoApproveMenu && !showBreakGlassMenu) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        showAutoApproveMenu &&
        autoApproveMenuRef.current &&
        !autoApproveMenuRef.current.contains(e.target as Node)
      ) {
        setShowAutoApproveMenu(false);
      }
      if (
        showBreakGlassMenu &&
        breakGlassMenuRef.current &&
        !breakGlassMenuRef.current.contains(e.target as Node)
      ) {
        setShowBreakGlassMenu(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    return () => window.removeEventListener("mousedown", onPointerDown);
  }, [showAutoApproveMenu, showBreakGlassMenu]);

  useEffect(() => {
    setShowAutoApproveMenu(false);
    setShowBreakGlassMenu(false);
    if (activeSession?.auto_approve_scope) {
      setAutoApproveDraftScope(activeSession.auto_approve_scope);
    }
  }, [activeSession?.session_id, activeSession?.auto_approve_scope]);

  // Bootstrap Rust backend state & event listeners
  useEffect(() => {
    void (async () => {
      try {
        const [info, presets, hosts, hiddenAliases, saved, activeSessions, audit] =
          await Promise.all([
            getAppInfo(),
            listPolicyPresets(),
            listSshConfigHosts(),
            listHiddenSshHosts(),
            listSavedHosts(),
            listSessions(),
            listAuditEvents(100),
          ]);
        setAppInfo(info);
        setPresets(presets);
        setSshHosts(hosts);
        setHiddenSshHosts(hiddenAliases);
        setSavedHosts(saved);
        setSessions(activeSessions);
        setAuditEvents(audit);

        const infoMcp = await getMcpInfo();
        if (infoMcp) {
          setMcpInfo(infoMcp);
        } else {
          setTimeout(() => {
            void getMcpInfo().then(setMcpInfo).catch(() => {});
          }, 800);
        }
      } catch (err) {
        console.error("Bootstrap error:", err);
      }
    })();

    let disposed = false;
    let unlistenAi: (() => void) | null = null;
    let unlistenHitl: (() => void) | null = null;
    let unlistenHitlResolved: (() => void) | null = null;
    let unlistenTransfer: (() => void) | null = null;
    let unlistenOpenConnect: (() => void) | null = null;
    let unlistenSessionOpened: (() => void) | null = null;

    void onAiActivity((ev) => {
      if (disposed) return;
      setAiActivity(ev);
      refreshAudit();
    }).then((fn) => {
      if (disposed) fn();
      else unlistenAi = fn;
    });

    void onHitlRequest((prompt) => {
      if (disposed) return;
      pushHitlRequest(prompt);
    }).then((fn) => {
      if (disposed) fn();
      else unlistenHitl = fn;
    });

    void onHitlResolved((ev) => {
      if (disposed) return;
      shiftHitlRequest(ev.request_id);
      const st = useWorkspaceStore.getState();
      if (st.hitlQueue.length === 0 && st.aiActivity?.kind === "awaiting_hitl") {
        setAiActivity(null);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlistenHitlResolved = fn;
    });

    void onTransferProgress((ev) => {
      if (disposed) return;
      setActiveTransfer(ev.done ? null : ev);
    }).then((fn) => {
      if (disposed) fn();
      else unlistenTransfer = fn;
    });

    void onSessionOpened((sess) => {
      if (disposed) return;
      const exists = useWorkspaceStore
        .getState()
        .sessions.some((x) => x.session_id === sess.session_id);
      if (exists) {
        updateSession(sess);
      } else {
        upsertSession(sess);
      }
      refreshAudit();
    }).then((fn) => {
      if (disposed) fn();
      else unlistenSessionOpened = fn;
    });

    void onOpenConnectDialog((ev) => {
      if (disposed) return;
      openConnectModal({
        alias: ev.alias,
        hostname: ev.hostname,
        port: ev.port,
        user: ev.user,
        inferred_env: ev.environment,
        auth_kind: ev.auth_kind,
        identity_file: ev.key_path,
        identity_agent: ev.identity_agent ?? null,
        proxy_jump: ev.proxy_jump,
        proxy_command: ev.proxy_command ?? null,
        forward_agent: Boolean(ev.forward_agent),
        has_saved_secret: ev.has_saved_secret,
        extra_read_paths: ev.extra_read_paths,
        extra_write_paths: ev.extra_write_paths,
        mode: "edit",
        mcp_notice: ev.notice,
      });
    }).then((fn) => {
      if (disposed) fn();
      else unlistenOpenConnect = fn;
    });

    return () => {
      disposed = true;
      if (unlistenAi) unlistenAi();
      if (unlistenHitl) unlistenHitl();
      if (unlistenHitlResolved) unlistenHitlResolved();
      if (unlistenTransfer) unlistenTransfer();
      if (unlistenOpenConnect) unlistenOpenConnect();
      if (unlistenSessionOpened) unlistenSessionOpened();
    };
  }, [
    setAppInfo,
    setMcpInfo,
    setPresets,
    setSshHosts,
    setSavedHosts,
    setSessions,
    upsertSession,
    updateSession,
    openConnectModal,
    setAuditEvents,
    setAiActivity,
    setActiveTransfer,
    pushHitlRequest,
    shiftHitlRequest,
    refreshAudit,
  ]);

  // Auto-settle non-blocking AI Pulse statuses back to Idle after 12s
  useEffect(() => {
    if (!aiActivity || aiActivity.kind === "awaiting_hitl") return;
    const timer = window.setTimeout(() => {
      setAiActivity(null);
    }, 12_000);
    return () => window.clearTimeout(timer);
  }, [aiActivity, setAiActivity]);

  // Load per-host bookmarks & poll Server Vitals (no 1s session polling — timers tick locally!)
  useEffect(() => {
    setReconnectError(null);
    if (!activeSession) {
      setVitals(null);
      setBookmarks([]);
      return;
    }

    const targetSessionId = activeSession.session_id;
    let cancelled = false;

    void listBookmarks(activeSession.host_alias)
      .then((bms) => {
        if (!cancelled) setBookmarks(bms);
      })
      .catch(() => {
        if (!cancelled) setBookmarks([]);
      });

    const checkHealth = () => {
      void checkSessionHealth(targetSessionId)
        .then((ok) => {
          if (!cancelled && !ok) setSessionDisconnected(targetSessionId, true);
        })
        .catch(() => {});
    };

    const fetchVitals = () => {
      if (!activeSession.sftp_only) {
        void getServerVitals(targetSessionId)
          .then((v) => {
            if (cancelled) return;
            setVitals(v);
            setSessionDisconnected(targetSessionId, false);
          })
          .catch(() => {
            if (cancelled) return;
            setVitals(null);
            checkHealth();
          });
      } else {
        setVitals(null);
        checkHealth();
      }
    };
    fetchVitals();

    const vitalsTimer = setInterval(fetchVitals, 15000);

    return () => {
      cancelled = true;
      clearInterval(vitalsTimer);
    };
  }, [
    activeSession?.session_id,
    activeSession?.host_alias,
    activeSession?.sftp_only,
    setBookmarks,
    setSessionDisconnected,
  ]);

  const refreshSessionsOnce = useCallback(() => {
    const seq = sessionMutationSeq.current;
    void listSessions()
      .then((latest) => {
        if (seq === sessionMutationSeq.current) {
          setSessions(latest);
        }
      })
      .catch(() => {});
  }, [setSessions]);

  const confirmDiscardIfDirty = useCallback(
    (targetSessionId: string) => {
      if (dirtyEditorSessionId && dirtyEditorSessionId === targetSessionId) {
        const ok = window.confirm(
          "You have unsaved changes in the editor for this session. Discard them?"
        );
        if (!ok) return false;
        setDirtyEditorSessionId(null);
      }
      return true;
    },
    [dirtyEditorSessionId, setDirtyEditorSessionId]
  );

  const handleSelectTab = useCallback(
    (nextSessionId: string) => {
      if (nextSessionId === activeSessionId) return;
      if (activeSessionId && !confirmDiscardIfDirty(activeSessionId)) {
        return;
      }
      setActiveSessionId(nextSessionId);
    },
    [activeSessionId, confirmDiscardIfDirty, setActiveSessionId]
  );

  const handleCloseTab = useCallback(
    async (sessionId: string) => {
      if (!confirmDiscardIfDirty(sessionId)) return;
      sessionMutationSeq.current += 1;
      removeSession(sessionId);
      try {
        await sshDisconnect(sessionId);
      } catch (err) {
        console.error("Failed to disconnect SSH session:", err);
      }
    },
    [confirmDiscardIfDirty, removeSession]
  );

  useEffect(() => {
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (dirtyEditorSessionId) {
        e.preventDefault();
        e.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [dirtyEditorSessionId]);

  // Suppress native WebView2 browser context menu ("More tools -> Share", etc.) outside text inputs/selections
  useEffect(() => {
    const onContextMenu = (e: MouseEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      if (target?.closest("input, textarea, [contenteditable='true'], .cm-editor")) {
        return;
      }
      const hasSelection = Boolean(window.getSelection()?.toString().trim());
      if (hasSelection && target?.closest(".select-text, pre, code")) {
        return;
      }
      e.preventDefault();
    };
    window.addEventListener("contextmenu", onContextMenu);
    return () => window.removeEventListener("contextmenu", onContextMenu);
  }, []);

  // Global Power-User Keyboard Shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest(".xterm")) {
        // Never hijack Ctrl+W, Ctrl+J, Ctrl+K, etc. while focused inside the PTY shell
        if ((e.ctrlKey || e.metaKey) && e.key === "`") {
          e.preventDefault();
          toggleTerminal();
        }
        return;
      }
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      const mod = e.ctrlKey || e.metaKey;
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowCommandPalette(true);
      } else if (mod && e.key.toLowerCase() === "w" && activeSession) {
        e.preventDefault();
        void handleCloseTab(activeSession.session_id);
      } else if (mod && e.shiftKey && e.key.toLowerCase() === "l") {
        e.preventDefault();
        toggleAiLens();
      } else if (mod && e.shiftKey && e.key.toLowerCase() === "b") {
        e.preventDefault();
        if (activeSession && activeSession.environment === "prod") {
          void toggleBreakGlass(activeSession.session_id).then(updateSession);
        }
      } else if (mod && e.key === "`") {
        e.preventDefault();
        toggleTerminal();
      } else if (mod && e.key.toLowerCase() === "j") {
        e.preventDefault();
        toggleAuditDrawer();
        refreshAudit();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    activeSession,
    handleCloseTab,
    setShowCommandPalette,
    toggleAiLens,
    toggleTerminal,
    toggleAuditDrawer,
    updateSession,
    refreshAudit,
  ]);

  const handleDeleteSavedHost = async (alias: string) => {
    if (!window.confirm(`Remove saved host "${alias}" from Saved Hosts?`)) {
      return;
    }
    await deleteSavedHost(alias);
    const updated = await listSavedHosts();
    setSavedHosts(updated);
  };

  const reconnectingRef = useRef(false);
  const autoReconnectStateRef = useRef<
    Map<string, { attempts: number; lastAttemptMs: number }>
  >(new Map());
  const lastFocusProbeMsRef = useRef(0);

  const handleReconnect = useCallback(
    async (sessionId: string, opts?: { manual?: boolean }) => {
      if (reconnectingRef.current) return;
      reconnectingRef.current = true;
      setReconnecting(true);
      setReconnectError(null);
      if (opts?.manual) {
        autoReconnectStateRef.current.delete(sessionId);
      }
      try {
        const updated = await sshReconnect(sessionId);
        autoReconnectStateRef.current.delete(sessionId);
        upsertSession(updated);
        refreshAudit();
      } catch (err) {
        setReconnectError(String(err));
      } finally {
        reconnectingRef.current = false;
        setReconnecting(false);
      }
    },
    [upsertSession, refreshAudit]
  );

  // Foreground auto-reconnect for the active selected host:
  // - If the active session becomes disconnected while WizSSH is focused, try automatically (max 2 attempts, 15s cooldown).
  // - When returning to foreground (focus / visibilitychange), probe the active session and auto-reconnect if disconnected (10s cooldown).
  useEffect(() => {
    if (!activeSession) return;
    const sid = activeSession.session_id;
    if (!activeSession.disconnected) {
      autoReconnectStateRef.current.delete(sid);
      return;
    }

    const tryAutoReconnect = (isForegroundReturn: boolean) => {
      if (reconnectingRef.current) return;
      if (document.visibilityState !== "visible" || !document.hasFocus()) return;
      const now = Date.now();
      const prev = autoReconnectStateRef.current.get(sid) ?? {
        attempts: 0,
        lastAttemptMs: 0,
      };
      const cooldownMs = isForegroundReturn ? 10_000 : 15_000;
      if (now - prev.lastAttemptMs < cooldownMs) return;
      if (!isForegroundReturn && prev.attempts >= 2) return;
      autoReconnectStateRef.current.set(sid, {
        attempts: isForegroundReturn ? 1 : prev.attempts + 1,
        lastAttemptMs: now,
      });
      void handleReconnect(sid);
    };

    tryAutoReconnect(false);

    const onForeground = () => tryAutoReconnect(true);
    const onVisibility = () => {
      if (document.visibilityState === "visible") tryAutoReconnect(true);
    };
    window.addEventListener("focus", onForeground);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("focus", onForeground);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [activeSession?.session_id, activeSession?.disconnected, handleReconnect]);

  // Also probe active connected session when returning to foreground (e.g. after PC sleep/network switch)
  useEffect(() => {
    if (!activeSession || activeSession.disconnected) return;
    const sid = activeSession.session_id;
    let cancelled = false;

    const probeOnForeground = () => {
      if (document.visibilityState !== "visible" || reconnectingRef.current) return;
      const now = Date.now();
      if (now - lastFocusProbeMsRef.current < 5_000) return;
      lastFocusProbeMsRef.current = now;
      void checkSessionHealth(sid)
        .then((ok) => {
          if (!cancelled && !ok) {
            setSessionDisconnected(sid, true);
          }
        })
        .catch(() => {});
    };

    window.addEventListener("focus", probeOnForeground);
    document.addEventListener("visibilitychange", probeOnForeground);
    return () => {
      cancelled = true;
      window.removeEventListener("focus", probeOnForeground);
      document.removeEventListener("visibilitychange", probeOnForeground);
    };
  }, [activeSession?.session_id, activeSession?.disconnected, setSessionDisconnected]);

  const hostFilterQuery = hostFilter.trim().toLowerCase();
  const matchesHostFilter = (alias: string, hostname: string, user: string) =>
    !hostFilterQuery ||
    alias.toLowerCase().includes(hostFilterQuery) ||
    hostname.toLowerCase().includes(hostFilterQuery) ||
    user.toLowerCase().includes(hostFilterQuery);

  const filteredSavedHosts = savedHosts.filter((h) =>
    matchesHostFilter(h.alias, h.hostname, h.user)
  );

  const handleRemoveBookmark = async (hostAlias: string, remotePath: string) => {
    await removeBookmark(hostAlias, remotePath);
    const updated = await listBookmarks(hostAlias);
    setBookmarks(updated);
  };

  const visibleSshHosts = sshHosts.filter(
    (h) =>
      !h.is_git_host &&
      !hiddenSshHosts.includes(h.alias) &&
      matchesHostFilter(h.alias, h.hostname, h.user)
  );
  const filteredOutSshHosts = sshHosts.filter(
    (h) => h.is_git_host || hiddenSshHosts.includes(h.alias)
  );

  const handleHideSshHost = async (alias: string) => {
    const updated = await hideSshHost(alias);
    setHiddenSshHosts(updated);
  };

  const handleUnhideSshHost = async (alias: string) => {
    const updated = await unhideSshHost(alias);
    setHiddenSshHosts(updated);
  };

  return (
    <div className="flex h-screen w-screen flex-col bg-background text-foreground select-none">
      {/* 2px Tactile Environment Safety Glow */}
      <div
        className={cn(
          "h-[2px] w-full shrink-0 transition-colors",
          envStyle.glow
        )}
      />

      {/* Top Tab & Safety Controls Bar */}
      <header
        className={cn(
          "flex h-10 shrink-0 items-center justify-between border-b px-3 transition-colors",
          envStyle.tabTint
        )}
      >
        <div className="flex min-w-0 items-center gap-2">
          <div className="flex items-center gap-1.5 font-semibold tracking-tight text-sm shrink-0">
            <WizSshLogo variant="compact" className="h-5 w-5" />
            <span className="flex items-baseline gap-0.5">
              <span>Wiz</span>
              <span className="font-mono text-ai">SSH</span>
            </span>
          </div>

          <span className="text-border">/</span>

          {/* Multi-Tab Session Bar */}
          <div className="flex items-center gap-1 overflow-x-auto">
            {sessions.map((sess) => {
              const st = ENV_STYLES[sess.environment];
              const isActive = sess.session_id === activeSessionId;
              return (
                <div
                  key={sess.session_id}
                  onClick={() => handleSelectTab(sess.session_id)}
                  className={cn(
                    "group flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs cursor-pointer transition-colors",
                    isActive
                      ? "border-border bg-surface text-foreground shadow-xs"
                      : "border-transparent text-muted hover:bg-surface/60 hover:text-foreground"
                  )}
                >
                  <span
                    className={cn("h-2 w-2 rounded-full shrink-0", st.dot)}
                  />
                  <span className="font-mono font-medium truncate max-w-36">
                    {sess.host_alias}
                  </span>
                  <span
                    className={cn(
                      "rounded border px-1 text-[9px] font-semibold",
                      st.badge
                    )}
                  >
                    {st.label}
                  </span>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleCloseTab(sess.session_id);
                    }}
                    className="ml-0.5 rounded p-0.5 opacity-60 hover:bg-surface-elevated hover:opacity-100 cursor-pointer"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </div>
              );
            })}

            <button
              type="button"
              onClick={() => openConnectModal(null)}
              className="flex items-center gap-1 rounded-md border border-dashed border-border px-2 py-1 text-xs text-muted hover:border-primary hover:text-foreground cursor-pointer"
              title="New SSH/SFTP Connection"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Connect</span>
            </button>
          </div>
        </div>

        {/* Right Controls: Break-Glass (PROD), Auto-Approve (OPEN), Sudo, Policy, MCP, Command Palette */}
        <div className="flex items-center gap-1.5 shrink-0">
          {activeSession && activeSession.environment === "dev" && (
            <div className="relative" ref={autoApproveMenuRef}>
              <button
                type="button"
                onClick={() => setShowAutoApproveMenu((v) => !v)}
                className={cn(
                  "flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium cursor-pointer transition-colors",
                  activeSession.auto_approve_active
                    ? activeSession.auto_approve_scope === "full_dev"
                      ? "border-orange-500/60 bg-orange-500/20 text-orange-700 dark:text-orange-300"
                      : "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                    : permanentOpenAutoFiles || permanentOpenAutoCmds
                      ? "border-emerald-500/45 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300"
                      : "border-border bg-surface text-muted hover:text-foreground"
                )}
                title="Fast-Dev Auto-Approve for this OPEN session (Secret Shield, hard_block, sudo, env & auto-snapshots always stay active)"
              >
                <Zap className="h-3.5 w-3.5" />
                {activeSession.auto_approve_active ? (
                  <span className="font-mono tabular-nums">
                    AUTO:{" "}
                    {activeSession.auto_approve_scope === "full_dev"
                      ? "FULL DEV"
                      : activeSession.auto_approve_scope === "files_and_commands"
                        ? "SAFE CMDS"
                        : "FILES"}{" "}
                    ·{" "}
                    {activeSession.auto_approve_expires_at ? (
                      <CountdownLabel
                        expiresAt={activeSession.auto_approve_expires_at}
                        onExpired={refreshSessionsOnce}
                      />
                    ) : (
                      "SESSION"
                    )}
                  </span>
                ) : permanentOpenAutoFiles || permanentOpenAutoCmds ? (
                  <span className="font-mono text-[11px]">
                    AUTO (POLICY)
                  </span>
                ) : (
                  <span>Auto-Approve</span>
                )}
                <ChevronDown className="h-3 w-3 opacity-70" />
              </button>

              {showAutoApproveMenu && (
                <div className="absolute right-0 top-full z-50 mt-1.5 w-80 rounded-lg border bg-surface p-3 shadow-2xl space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-foreground flex items-center gap-1.5">
                      <Zap className="h-3.5 w-3.5 text-amber-400" />
                      OPEN Fast Auto-Approve
                    </span>
                    {activeSession.auto_approve_active && (
                      <button
                        type="button"
                        onClick={() => {
                          void setAutoApprove(activeSession.session_id, false)
                            .then((s) => {
                              updateSession(s);
                              refreshAudit();
                              setShowAutoApproveMenu(false);
                            })
                            .catch(() => {});
                        }}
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
                      ).map((sc) => {
                        const isSelected = autoApproveDraftScope === sc.id;
                        return (
                          <button
                            key={sc.id}
                            type="button"
                            onClick={() => {
                              setAutoApproveDraftScope(sc.id);
                              if (
                                activeSession.auto_approve_active &&
                                activeSession.auto_approve_scope !== sc.id
                              ) {
                                const remainingMins =
                                  activeSession.auto_approve_expires_at
                                    ? Math.max(
                                        1,
                                        Math.ceil(
                                          (Date.parse(
                                            activeSession.auto_approve_expires_at
                                          ) -
                                            Date.now()) /
                                            60000
                                        )
                                      )
                                    : null;
                                void setAutoApprove(
                                  activeSession.session_id,
                                  true,
                                  sc.id,
                                  remainingMins
                                )
                                  .then((s) => {
                                    updateSession(s);
                                    refreshAudit();
                                  })
                                  .catch(() => {});
                              }
                            }}
                            className={cn(
                              "rounded border px-1.5 py-1 text-[11px] font-medium cursor-pointer transition-colors whitespace-nowrap",
                              isSelected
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
                        );
                      })}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                      {activeSession.auto_approve_active
                        ? "Reset duration"
                        : "Activate for this session"}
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
                          onClick={() => {
                            void setAutoApprove(
                              activeSession.session_id,
                              true,
                              autoApproveDraftScope,
                              opt.mins
                            )
                              .then((s) => {
                                updateSession(s);
                                refreshAudit();
                                setShowAutoApproveMenu(false);
                              })
                              .catch(() => {});
                          }}
                          className={cn(
                            "rounded border px-1.5 py-1 font-mono text-[11px] cursor-pointer transition-colors",
                            activeSession.auto_approve_active &&
                              opt.mins === null &&
                              !activeSession.auto_approve_expires_at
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
                    {autoApproveDraftScope === "full_dev" ? (
                      <>
                        <strong className="text-orange-300">Full Dev:</strong>{" "}
                        auto-approves writes &amp; all commands on this dev host (
                        <code>docker exec</code>, <code>curl</code>, scripts, globs).
                      </>
                    ) : autoApproveDraftScope === "files_and_commands" ? (
                      <>
                        <strong className="text-amber-300">Safe Cmds:</strong>{" "}
                        auto-approves writes &amp; commands in{" "}
                        <code>fast_auto_approve_allow</code>.
                      </>
                    ) : (
                      <>
                        <strong className="text-primary">Files only:</strong>{" "}
                        auto-approves file edits inside <code>write_paths</code>.
                      </>
                    )}{" "}
                    Secret Shield, <code>hard_block</code>, <code>sudo</code>,{" "}
                    <code>env</code> &amp; snapshots always stay enforced.
                  </p>

                  <div className="border-t pt-2">
                    <button
                      type="button"
                      onClick={() => {
                        setShowAutoApproveMenu(false);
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

          {activeSession && activeSession.environment === "prod" && (
            <div className="relative" ref={breakGlassMenuRef}>
              <button
                type="button"
                onClick={() => setShowBreakGlassMenu((v) => !v)}
                className={cn(
                  "flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium cursor-pointer transition-colors",
                  activeSession.break_glass_expires_at
                    ? "border-rose-500/50 bg-rose-500/15 text-rose-700 dark:text-rose-300"
                    : "border-border bg-surface text-muted hover:text-foreground"
                )}
                title="Temporarily allow connected AI IDEs to propose Diff edits on STRICT (manual edits always work). Shortcut: Ctrl+Shift+B"
              >
                {activeSession.break_glass_expires_at ? (
                  <>
                    <Unlock className="h-3.5 w-3.5" />
                    <span className="font-mono tabular-nums">
                      AI EDITS ·{" "}
                      <CountdownLabel
                        expiresAt={activeSession.break_glass_expires_at}
                        onExpired={refreshSessionsOnce}
                      />
                    </span>
                  </>
                ) : (
                  <>
                    <Lock className="h-3.5 w-3.5" />
                    <span>Unlock AI Edits</span>
                  </>
                )}
                <ChevronDown className="h-3 w-3 opacity-70" />
              </button>

              {showBreakGlassMenu && (
                <div className="absolute right-0 top-full z-50 mt-1.5 w-64 rounded-lg border bg-surface p-3 shadow-2xl space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-foreground flex items-center gap-1.5">
                      <Unlock className="h-3.5 w-3.5 text-rose-400" />
                      STRICT Break-Glass
                    </span>
                    {activeSession.break_glass_expires_at && (
                      <button
                        type="button"
                        onClick={() => {
                          void toggleBreakGlass(activeSession.session_id)
                            .then((s) => {
                              updateSession(s);
                              refreshAudit();
                              setShowBreakGlassMenu(false);
                            })
                            .catch(() => {});
                        }}
                        className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-medium text-rose-400 hover:bg-rose-500/25 cursor-pointer"
                      >
                        Revoke
                      </button>
                    )}
                  </div>

                  <div className="space-y-1">
                    <span className="block text-[10px] font-medium uppercase tracking-wider text-muted">
                      Timed maintenance window
                    </span>
                    <div className="grid grid-cols-4 gap-1">
                      {(
                        [
                          { label: "15m", mins: 15 },
                          { label: "30m", mins: 30 },
                          { label: "1h", mins: 60 },
                          { label: "2h", mins: 120 },
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.label}
                          type="button"
                          onClick={() => {
                            void toggleBreakGlass(
                              activeSession.session_id,
                              opt.mins
                            )
                              .then((s) => {
                                updateSession(s);
                                refreshAudit();
                                setShowBreakGlassMenu(false);
                              })
                              .catch(() => {});
                          }}
                          className="rounded border border-border bg-background px-1.5 py-1 font-mono text-[11px] text-foreground hover:border-rose-500/60 hover:bg-rose-500/10 cursor-pointer transition-colors"
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <p className="text-[10px] leading-snug text-muted">
                    Always auto-expires on STRICT. Every AI file edit &amp;
                    mutating command still requires HITL Diff/approval.
                  </p>
                </div>
              )}
            </div>
          )}

          {activeSession?.sudo_expires_at && (
            <button
              type="button"
              onClick={() =>
                void revokeSudo(activeSession.session_id).then(updateSession)
              }
              className="flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/12 px-2 py-1 font-mono text-[11px] text-amber-700 dark:text-amber-300 cursor-pointer"
              title="Click to revoke sudo password from RAM immediately"
            >
              <KeyRound className="h-3 w-3" />
              <span className="tabular-nums">
                sudo{" "}
                <CountdownLabel
                  expiresAt={activeSession.sudo_expires_at}
                  onExpired={refreshSessionsOnce}
                />
              </span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setShowPolicyModal(true)}
            className="flex items-center gap-1 rounded-md border bg-surface px-2 py-1 text-xs text-muted hover:text-foreground cursor-pointer"
            title="Inspect & Configure AI Access Profiles & Secret Shield"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            <span className="hidden xl:inline">AI Profiles</span>
          </button>

          <button
            type="button"
            onClick={() => setShowMcpModal(true)}
            className="flex items-center gap-1 rounded-md border bg-surface px-2 py-1 text-xs text-muted hover:text-foreground cursor-pointer"
            title="Local MCP Server Configuration & HITL Demo"
          >
            <Radio
              className={cn(
                "h-3.5 w-3.5",
                mcpInfo?.running ? "text-emerald-400" : "text-muted"
              )}
            />
            <span className="hidden lg:inline">MCP</span>
          </button>

          <button
            type="button"
            onClick={() => setShowCommandPalette(true)}
            className="flex items-center gap-1 rounded-md border bg-surface px-2 py-1 text-xs text-muted hover:text-foreground cursor-pointer"
            title="Command Palette (Ctrl+K)"
          >
            <Command className="h-3.5 w-3.5" />
            <span className="font-mono text-[11px]">Ctrl+K</span>
          </button>
        </div>
      </header>

      {/* Main Workspace */}
      <div className="flex min-h-0 flex-1">
        {/* Left Sidebar */}
        <aside className="flex w-60 shrink-0 flex-col border-r bg-surface p-2.5 overflow-y-auto">
          {activeSession && (
            <>
              {/* Compact Active Host Summary Card (Profile bound to Host Settings) */}
              <div className="mb-3 rounded-md border bg-surface-elevated/40 p-2.5 space-y-2">
                {(() => {
                  const envStyle = ENV_STYLES[activeSession.environment];
                  const baseEnv =
                    activeSession.base_environment ?? activeSession.environment;
                  const isAiPaused =
                    activeSession.environment === "locked" &&
                    baseEnv !== "locked";
                  const isBaseLocked = baseEnv === "locked";
                  const handleTogglePauseAi = () => {
                    if (isBaseLocked) return;
                    const nextEnv = isAiPaused ? baseEnv : "locked";
                    void setSessionEnvironment(
                      activeSession.session_id,
                      nextEnv
                    )
                      .then((updated) => {
                        upsertSession(updated);
                        refreshAudit();
                      })
                      .catch(() => {});
                  };
                  const savedMatch = savedHosts.find(
                    (h) => h.alias === activeSession.host_alias
                  );
                  const openEditActiveHost = () => {
                    openConnectModal({
                      mode: "edit",
                      alias: activeSession.host_alias,
                      hostname: savedMatch?.hostname ?? activeSession.hostname,
                      port: savedMatch?.port ?? activeSession.port,
                      user: savedMatch?.user ?? activeSession.user,
                      identity_file: savedMatch?.key_path ?? null,
                      identity_agent: savedMatch?.identity_agent ?? null,
                      proxy_jump:
                        savedMatch?.proxy_jump ??
                        activeSession.proxy_jump ??
                        null,
                      proxy_command:
                        savedMatch?.proxy_command ??
                        activeSession.proxy_command ??
                        null,
                      forward_agent: Boolean(
                        savedMatch?.forward_agent ?? activeSession.forward_agent
                      ),
                      inferred_env: savedMatch?.environment ?? baseEnv,
                      auth_kind: savedMatch?.auth_kind,
                      has_saved_secret: savedMatch?.has_saved_secret ?? false,
                      extra_read_paths:
                        savedMatch?.extra_read_paths ??
                        activeSession.extra_read_paths,
                      extra_write_paths:
                        savedMatch?.extra_write_paths ??
                        activeSession.extra_write_paths,
                    });
                  };
                  const overrideCount =
                    activeSession.extra_read_paths.length +
                    activeSession.extra_write_paths.length;
                  return (
                    <>
                      <div className="space-y-0.5">
                        <div className="flex items-center justify-between gap-1.5">
                          <span
                            className="font-mono text-[10.5px] text-foreground truncate"
                            title={`${activeSession.user}@${activeSession.hostname}:${activeSession.port}`}
                          >
                            {activeSession.user}@{activeSession.hostname}
                            {activeSession.port !== 22
                              ? `:${activeSession.port}`
                              : ""}
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              setShowPolicyModal(true, activeSession.environment)
                            }
                            className={cn(
                              "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase shrink-0 cursor-pointer hover:brightness-125 transition-all",
                              envStyle.badge
                            )}
                            title={
                              isAiPaused
                                ? `AI paused for this session (Host profile: ${ENV_STYLES[baseEnv].name}) — click to inspect rules`
                                : `Host AI Access Profile: ${envStyle.name} — click to inspect rules (change in Edit Host)`
                            }
                          >
                            {isAiPaused ? "AI PAUSED" : envStyle.label}
                          </button>
                        </div>
                        {activeSession.proxy_command ? (
                          <div
                            className="font-mono text-[9.5px] text-muted truncate"
                            title={activeSession.proxy_command}
                          >
                            via ProxyCommand
                          </div>
                        ) : activeSession.proxy_jump ? (
                          <div className="font-mono text-[9.5px] text-muted truncate">
                            via {activeSession.proxy_jump}
                          </div>
                        ) : null}
                      </div>

                      <p className="text-[10px] text-muted leading-snug">
                        {isAiPaused
                          ? `AI paused (Human-Only). Resume anytime to restore ${ENV_STYLES[baseEnv].label}.`
                          : activeSession.environment === "prod" &&
                              activeSession.break_glass_expires_at
                            ? "Break-Glass ON: AI can propose Diffs (HITL)."
                            : activeSession.environment === "dev" &&
                                activeSession.auto_approve_active
                              ? activeSession.auto_approve_scope === "full_dev"
                                ? "Auto-Approve ON (Full Dev): all non-sudo/non-hard_block commands run automatically; Secret Shield stays protected."
                                : activeSession.auto_approve_scope ===
                                    "files_and_commands"
                                  ? "Auto-Approve ON (Safe Cmds): allowlisted commands & file edits auto-approve; Secret Shield, hard_block & sudo stay protected."
                                  : "Auto-Approve ON (Files only): snapshots & Secret Shield stay active."
                              : envStyle.summary}
                      </p>

                      {overrideCount > 0 && (
                        <button
                          type="button"
                          onClick={openEditActiveHost}
                          className="block font-mono text-[10px] text-primary hover:underline cursor-pointer"
                          title="Edit per-host folder overrides and AI profile"
                        >
                          +{overrideCount} host folder override(s)
                        </button>
                      )}

                      <div className="flex items-center gap-1.5 pt-0.5">
                        <button
                          type="button"
                          onClick={openEditActiveHost}
                          title="Edit host settings, credentials, folder overrides & AI Access Profile"
                          className="flex-1 min-w-0 h-6 flex items-center justify-center gap-1 rounded border bg-background px-2 text-[10px] text-muted hover:text-foreground cursor-pointer whitespace-nowrap"
                        >
                          <Edit3 className="h-3 w-3 shrink-0" />
                          Edit Host
                        </button>
                        <button
                          type="button"
                          disabled={isBaseLocked}
                          onClick={handleTogglePauseAi}
                          title={
                            isBaseLocked
                              ? "Host profile is Human-Only — change in Edit Host"
                              : isAiPaused
                                ? `Resume AI access (${ENV_STYLES[baseEnv].label})`
                                : "Temporarily switch this session to Human-Only (hide from MCP/AI)"
                          }
                          className={cn(
                            "flex-1 min-w-0 h-6 flex items-center justify-center gap-1 rounded border px-2 text-[10px] whitespace-nowrap transition-colors",
                            isBaseLocked
                              ? "border-border/60 bg-background/50 text-muted/60 cursor-not-allowed"
                              : isAiPaused
                                ? "border-amber-500/45 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25 cursor-pointer font-medium"
                                : "border-border bg-background text-muted hover:text-foreground cursor-pointer"
                          )}
                        >
                          {isBaseLocked ? (
                            <>
                              <Lock className="h-3 w-3 shrink-0" />
                              AI Locked
                            </>
                          ) : isAiPaused ? (
                            <>
                              <Play className="h-3 w-3 shrink-0" />
                              Resume AI
                            </>
                          ) : (
                            <>
                              <Pause className="h-3 w-3 shrink-0" />
                              Pause AI
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void handleCloseTab(activeSession.session_id)
                          }
                          aria-label="Disconnect session"
                          className="h-6 w-7 shrink-0 flex items-center justify-center rounded border border-rose-500/35 bg-rose-500/10 text-rose-400 hover:bg-rose-500/20 cursor-pointer"
                          title="Disconnect session (Ctrl+W)"
                        >
                          <LogOut className="h-3 w-3 shrink-0" />
                        </button>
                      </div>
                    </>
                  );
                })()}
              </div>

              {/* Per-Host Folder Bookmarks */}
              <div className="mb-3">
                <div className="mb-1 px-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">
                  Bookmarks ({bookmarks.length})
                </div>
                {bookmarks.length === 0 ? (
                  <div className="px-2 py-0.5 text-[11px] text-muted">
                    Click ★ in the path bar to pin folders
                  </div>
                ) : (
                  <div className="space-y-0.5">
                    {bookmarks.map((bm) => (
                      <div
                        key={bm.id}
                        className="group flex items-center justify-between rounded-md px-2 py-1 text-xs text-muted hover:bg-surface-elevated hover:text-foreground"
                      >
                        <button
                          type="button"
                          onClick={() =>
                            requestNavigate(
                              activeSession.session_id,
                              bm.remote_path
                            )
                          }
                          className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-mono cursor-pointer"
                          title={bm.remote_path}
                        >
                          <Star className="h-3 w-3 shrink-0 text-amber-400 fill-amber-400" />
                          <span className="truncate">{bm.remote_path}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void handleRemoveBookmark(
                              activeSession.host_alias,
                              bm.remote_path
                            )
                          }
                          className="opacity-0 group-hover:opacity-100 p-0.5 text-muted hover:text-rose-400 cursor-pointer"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}

          {/* Quick Sidebar Host Search (for 30+ servers) */}
          <div className="relative mb-2.5">
            <Search className="pointer-events-none absolute left-2 top-1.5 h-3 w-3 text-muted" />
            <input
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              placeholder="Filter hosts..."
              className="w-full rounded border bg-background pl-6 pr-5 py-1 font-mono text-[11px] outline-none focus:border-primary"
            />
            {hostFilter && (
              <button
                type="button"
                onClick={() => setHostFilter("")}
                className="absolute right-1.5 top-1 text-muted hover:text-foreground cursor-pointer"
              >
                <X className="h-3 w-3" />
              </button>
            )}
          </div>

          {/* Saved Hosts (with OS Keychain integration & Edit button) */}
          <div className="mb-3">
            <div className="mb-1 flex items-center justify-between px-1.5">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-muted">
                Saved Hosts ({filteredSavedHosts.length})
              </span>
              <button
                type="button"
                onClick={() => openConnectModal(null)}
                className="rounded px-1 text-[10px] text-primary hover:bg-surface-elevated cursor-pointer"
                title="Register new SSH host"
              >
                + Add
              </button>
            </div>
            {filteredSavedHosts.length === 0 ? (
              <div className="px-2 py-0.5 text-[11px] text-muted">
                {savedHosts.length === 0
                  ? "Click + Add to register your hosts & AI profiles"
                  : "No saved hosts match filter"}
              </div>
            ) : (
              <div className="space-y-0.5">
                {filteredSavedHosts.map((host) => {
                  const openSession = sessions.find(
                    (s) => s.host_alias === host.alias
                  );
                  const isActiveHost =
                    openSession?.session_id === activeSessionId;
                  return (
                  <div
                    key={host.alias}
                    className={cn(
                      "group flex items-center justify-between rounded-md px-2 py-1 text-xs hover:bg-surface-elevated hover:text-foreground",
                      isActiveHost
                        ? "bg-surface-elevated/70 text-foreground"
                        : openSession
                          ? "text-foreground/90"
                          : "text-muted"
                    )}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        if (openSession) {
                          setActiveSessionId(openSession.session_id);
                          return;
                        }
                        openConnectModal({
                          mode: "quick_connect",
                          alias: host.alias,
                          hostname: host.hostname,
                          port: host.port,
                          user: host.user,
                          identity_file: host.key_path,
                          identity_agent: host.identity_agent ?? null,
                          proxy_jump: host.proxy_jump ?? null,
                          proxy_command: host.proxy_command ?? null,
                          forward_agent: Boolean(host.forward_agent),
                          inferred_env: host.environment,
                          auth_kind: host.auth_kind,
                          has_saved_secret: host.has_saved_secret,
                          extra_read_paths: host.extra_read_paths,
                          extra_write_paths: host.extra_write_paths,
                        });
                      }}
                      title={
                        openSession
                          ? `Switch to open session (${host.alias})`
                          : `Connect to ${host.alias}`
                      }
                      className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-mono cursor-pointer"
                    >
                      <span
                        className={cn(
                          "h-1.5 w-1.5 rounded-full shrink-0",
                          ENV_STYLES[host.environment].dot
                        )}
                      />
                      <span className="truncate">{host.alias}</span>
                      {openSession && (
                        <span
                          className={cn(
                            "h-1.5 w-1.5 rounded-full shrink-0",
                            openSession.disconnected
                              ? "bg-amber-400"
                              : "bg-emerald-400"
                          )}
                          title={
                            openSession.disconnected
                              ? "Session open (disconnected)"
                              : "Session connected"
                          }
                        />
                      )}
                      {host.has_saved_secret && (
                        <KeyRound
                          className="h-2.5 w-2.5 shrink-0 text-emerald-400"
                          aria-label="Keychain secret saved"
                        />
                      )}
                    </button>
                    <div className="flex items-center gap-0.5 opacity-0 group-hover:opacity-100">
                      <button
                        type="button"
                        onClick={() =>
                          openConnectModal({
                            mode: "edit",
                            alias: host.alias,
                            hostname: host.hostname,
                            port: host.port,
                            user: host.user,
                            identity_file: host.key_path,
                            identity_agent: host.identity_agent ?? null,
                            proxy_jump: host.proxy_jump ?? null,
                            proxy_command: host.proxy_command ?? null,
                            forward_agent: Boolean(host.forward_agent),
                            inferred_env: host.environment,
                            auth_kind: host.auth_kind,
                            has_saved_secret: host.has_saved_secret,
                            extra_read_paths: host.extra_read_paths,
                            extra_write_paths: host.extra_write_paths,
                          })
                        }
                        className="p-0.5 text-muted hover:text-foreground cursor-pointer"
                        title="Edit host & AI profile"
                      >
                        <Edit3 className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteSavedHost(host.alias)}
                        className="p-0.5 text-muted hover:text-rose-400 cursor-pointer"
                        title="Remove saved host"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="mb-1 flex items-center justify-between px-1.5">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-muted">
              ~/.ssh/config ({visibleSshHosts.length})
            </span>
            {filteredOutSshHosts.length > 0 && (
              <button
                type="button"
                onClick={() => setShowHiddenConfigHosts(!showHiddenConfigHosts)}
                className="rounded px-1 text-[10px] text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
                title="Toggle hidden & Git hosts (GitHub/GitLab/Bitbucket)"
              >
                {showHiddenConfigHosts
                  ? "Hide filtered"
                  : `${filteredOutSshHosts.length} hidden`}
              </button>
            )}
          </div>
          <div className="space-y-0.5 mb-4">
            {visibleSshHosts.length === 0 && !showHiddenConfigHosts ? (
              <div className="px-2 py-1 text-[11px] text-muted">
                {filteredOutSshHosts.length > 0
                  ? `${filteredOutSshHosts.length} Git/hidden host(s) filtered`
                  : "No hosts found in ~/.ssh/config"}
              </div>
            ) : (
              visibleSshHosts.map((host) => {
                const openSession = sessions.find(
                  (s) => s.host_alias === host.alias
                );
                return (
                <div
                  key={host.alias}
                  className={cn(
                    "group flex items-center justify-between rounded-md px-2 py-1 text-xs hover:bg-surface-elevated hover:text-foreground",
                    openSession ? "text-foreground/90" : "text-muted"
                  )}
                >
                  <button
                    type="button"
                    onClick={() => {
                      if (openSession) {
                        setActiveSessionId(openSession.session_id);
                        return;
                      }
                      openConnectModal(host);
                    }}
                    title={
                      openSession
                        ? `Switch to open session (${host.alias})`
                        : `Connect to ${host.alias}`
                    }
                    className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-mono cursor-pointer"
                  >
                    <span
                      className={cn(
                        "h-1.5 w-1.5 rounded-full shrink-0",
                        ENV_STYLES[host.inferred_env].dot
                      )}
                    />
                    <span className="truncate">{host.alias}</span>
                  </button>
                  <div className="flex items-center gap-1">
                    <span className="font-mono text-[10px] opacity-60 group-hover:hidden">
                      :{host.port}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleHideSshHost(host.alias)}
                      className="hidden group-hover:inline-flex p-0.5 text-muted hover:text-foreground cursor-pointer"
                      title="Hide host from ~/.ssh/config list"
                    >
                      <EyeOff className="h-3 w-3" />
                    </button>
                  </div>
                </div>
                );
              })
            )}

            {showHiddenConfigHosts &&
              filteredOutSshHosts.map((host) => {
                const isManuallyHidden = hiddenSshHosts.includes(host.alias);
                return (
                  <div
                    key={host.alias}
                    className="flex items-center justify-between rounded-md px-2 py-1 text-xs text-muted/65 hover:bg-surface-elevated/60"
                  >
                    <button
                      type="button"
                      onClick={() => openConnectModal(host)}
                      className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-mono cursor-pointer"
                    >
                      <span className="truncate">{host.alias}</span>
                      {host.is_git_host && (
                        <span className="rounded border border-border px-1 text-[9px] uppercase">
                          git
                        </span>
                      )}
                    </button>
                    {isManuallyHidden && (
                      <button
                        type="button"
                        onClick={() => void handleUnhideSshHost(host.alias)}
                        className="p-0.5 text-primary hover:text-foreground cursor-pointer"
                        title="Unhide host"
                      >
                        <Eye className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                );
              })}
          </div>

          {import.meta.env.DEV && (
            <>
              <div className="mb-1 px-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted">
                Docker Test Targets
              </div>
              <div className="space-y-0.5">
                {DOCKER_TEST_HOSTS.map((host) => (
                  <button
                    key={host.alias}
                    type="button"
                    onClick={() => openConnectModal(host)}
                    className="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left text-xs text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
                  >
                    <span className="flex items-center gap-1.5 truncate font-mono">
                      <Server className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      <span className="truncate">{host.alias}</span>
                    </span>
                    <span className="font-mono text-[10px] tabular-nums opacity-70">
                      :{host.port}
                    </span>
                  </button>
                ))}
              </div>
            </>
          )}

          <div className="mt-auto pt-3 space-y-1">
            <button
              type="button"
              onClick={toggleTerminal}
              className={cn(
                "flex w-full items-center justify-between rounded-md px-2 py-1.5 text-xs cursor-pointer",
                showTerminal
                  ? "bg-surface-elevated text-foreground font-medium"
                  : "text-muted hover:bg-surface-elevated/60 hover:text-foreground"
              )}
            >
              <span className="flex items-center gap-2">
                <Terminal className="h-3.5 w-3.5 text-emerald-400" />
                Mini-Terminal
              </span>
              <span className="font-mono text-[10px]">Ctrl+`</span>
            </button>

            <button
              type="button"
              onClick={() => {
                toggleAuditDrawer();
                refreshAudit();
              }}
              className={cn(
                "flex w-full items-center justify-between rounded-md px-2 py-1.5 text-xs cursor-pointer",
                showAuditDrawer
                  ? "bg-surface-elevated text-foreground font-medium"
                  : "text-muted hover:bg-surface-elevated/60 hover:text-foreground"
              )}
            >
              <span className="flex items-center gap-2">
                <ScrollText className="h-3.5 w-3.5 text-sky-400" />
                Audit Drawer
              </span>
              <span className="font-mono text-[10px]">Ctrl+J</span>
            </button>
          </div>
        </aside>

        {/* Main Center Column */}
        <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          {activeSession?.disconnected && (
            <div className="flex shrink-0 items-center justify-between gap-3 border-b bg-amber-500/15 px-4 py-1.5 text-xs text-amber-200">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
                <span className="truncate">
                  SSH connection to{" "}
                  <strong className="font-mono">{activeSession.host_alias}</strong>{" "}
                  was lost (network drop or sleep).
                  {reconnectError ? ` — ${reconnectError}` : ""}
                </span>
              </div>
              <button
                type="button"
                disabled={reconnecting}
                onClick={() =>
                  void handleReconnect(activeSession.session_id, {
                    manual: true,
                  })
                }
                className="flex shrink-0 items-center gap-1.5 rounded bg-amber-500 px-3 py-1 text-xs font-semibold text-slate-950 hover:bg-amber-400 cursor-pointer disabled:opacity-50"
              >
                <RefreshCw
                  className={cn("h-3.5 w-3.5", reconnecting && "animate-spin")}
                />
                {reconnecting ? "Reconnecting..." : "Reconnect"}
              </button>
            </div>
          )}
          {activeSession ? (
            <>
              {!activeSession.sftp_only && (
                <div className="flex h-8 shrink-0 items-center justify-between border-b bg-surface/50 px-3 text-xs">
                  <div className="flex items-center gap-1">
                    {(
                      [
                        ["files", "Files", Folder],
                        ["health", "Health", Activity],
                        ["docker", "Docker", Box],
                        ["terminal", "Terminal", Terminal],
                      ] as const
                    ).map(([id, label, Icon]) => {
                      const active = activeWorkspaceTab === id;
                      return (
                        <button
                          key={id}
                          type="button"
                          onClick={() => setActiveWorkspaceTab(id)}
                          className={cn(
                            "flex items-center gap-1.5 rounded px-2.5 py-1 text-[11px] font-medium cursor-pointer transition-colors",
                            active
                              ? "bg-surface-elevated text-foreground border border-border/70"
                              : "text-muted hover:bg-surface-elevated/60 hover:text-foreground"
                          )}
                        >
                          <Icon className="h-3.5 w-3.5" />
                          <span>{label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              <div
                className={
                  activeWorkspaceTab === "files" || activeSession.sftp_only
                    ? "flex min-h-0 flex-1 flex-col"
                    : "hidden"
                }
              >
                <FileExplorer
                  key={activeSession.session_id}
                  session={activeSession}
                  isActiveTab={
                    activeWorkspaceTab === "files" || activeSession.sftp_only
                  }
                  onRefreshAudit={refreshAudit}
                />
              </div>

              {!activeSession.sftp_only && activeWorkspaceTab === "health" && (
                <Suspense
                  fallback={
                    <div className="flex flex-1 items-center justify-center font-mono text-xs text-muted">
                      Loading System Health &amp; Triage...
                    </div>
                  }
                >
                  <ServerHealthView
                    key={`health-${activeSession.session_id}`}
                    session={activeSession}
                  />
                </Suspense>
              )}

              {!activeSession.sftp_only && activeWorkspaceTab === "docker" && (
                <Suspense
                  fallback={
                    <div className="flex flex-1 items-center justify-center font-mono text-xs text-muted">
                      Loading Docker Standalone...
                    </div>
                  }
                >
                  <DockerStandaloneView
                    key={`docker-${activeSession.session_id}`}
                    session={activeSession}
                    onRefreshAudit={refreshAudit}
                  />
                </Suspense>
              )}

              {!activeSession.sftp_only && activeWorkspaceTab === "terminal" && (
                <Suspense
                  fallback={
                    <div className="flex flex-1 items-center justify-center bg-[#0b0d12] font-mono text-xs text-muted">
                      Loading full-screen terminal...
                    </div>
                  }
                >
                  <SyncedMiniTerminal
                    key={`term-full-${activeSession.session_id}`}
                    session={activeSession}
                    mode="full"
                    onDock={() => {
                      setActiveWorkspaceTab("files");
                      if (!showTerminal) toggleTerminal();
                    }}
                    onClose={() => setActiveWorkspaceTab("files")}
                  />
                </Suspense>
              )}
            </>
          ) : (
            <div className="flex flex-1 flex-col items-center justify-center p-8 text-center">
              <div className="mb-4 flex items-center justify-center">
                <WizSshLogo variant="badge" className="h-16 w-16" />
              </div>
              <h1 className="text-base font-semibold tracking-tight">
                Wiz<span className="font-mono text-ai">SSH</span> —
                AI-Safe Remote Workspace
              </h1>
              <p className="mt-1.5 max-w-md text-xs text-muted leading-relaxed">
                Connect to any Linux server over SSH/SFTP to browse files, edit
                configs safely with Diff &amp; rollback snapshots, and optionally
                connect your AI IDE with Secret Shield &amp; visual approval.
              </p>
              <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => openConnectModal(null)}
                  className="flex items-center gap-1.5 rounded-md bg-primary px-3.5 py-2 text-xs font-medium text-white hover:opacity-90 cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add Your First SSH Server
                </button>
                <button
                  type="button"
                  onClick={() => setShowMcpModal(true)}
                  className="flex items-center gap-1.5 rounded-md border bg-surface px-3.5 py-2 text-xs font-medium text-foreground hover:bg-surface-elevated cursor-pointer"
                >
                  <Radio className="h-3.5 w-3.5 text-emerald-400" />
                  Connect AI IDE (MCP)
                </button>
                <button
                  type="button"
                  onClick={() => void triggerHitlDemo(null).catch(() => {})}
                  className="flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-400 hover:bg-amber-500/20 cursor-pointer"
                  title="Preview Secret Shield blocking .env and a visual HITL Diff approval with zero SSH setup"
                >
                  <Play className="h-3.5 w-3.5" />
                  Try Firewall Demo
                </button>
              </div>
            </div>
          )}

          {showTerminal && activeSession && activeWorkspaceTab !== "terminal" && (
            <Suspense
              fallback={
                <div className="flex h-56 shrink-0 items-center justify-center border-t bg-[#0b0d12] font-mono text-xs text-muted">
                  Loading terminal...
                </div>
              }
            >
              <SyncedMiniTerminal
                session={activeSession}
                mode="docked"
                onExpand={() => setActiveWorkspaceTab("terminal")}
                onClose={toggleTerminal}
              />
            </Suspense>
          )}

          <AuditDrawer onRefresh={refreshAudit} />
        </div>
      </div>

      {/* Bottom Status Bar */}
      <footer className="flex h-7 shrink-0 items-center justify-between border-t bg-surface px-3 text-[11px] text-muted">
        <div className="flex items-center gap-4 min-w-0">
          <button
            type="button"
            onClick={() => setShowMcpModal(true)}
            className="flex items-center gap-1.5 hover:text-foreground cursor-pointer shrink-0"
          >
            <Radio
              className={cn(
                "h-3 w-3",
                mcpInfo?.running ? "text-emerald-400" : "text-muted"
              )}
            />
            <span className="font-mono">
              {mcpInfo?.running
                ? `MCP 127.0.0.1:${mcpInfo.port}`
                : "MCP Standby"}
            </span>
          </button>

          <span
            className={cn(
              "flex items-center gap-1.5 truncate",
              (aiActivity?.kind === "blocked_secret" ||
                aiActivity?.kind === "rejected" ||
                aiActivity?.kind === "error") &&
                "text-rose-400 font-medium",
              aiActivity?.kind === "awaiting_hitl" &&
                "text-amber-400 font-medium",
              aiActivity?.kind === "executing" && "text-sky-400 font-medium",
              (aiActivity?.kind === "reading" ||
                aiActivity?.kind === "searching" ||
                aiActivity?.kind === "approved") &&
                "text-emerald-400"
            )}
          >
            {aiActivity?.kind === "blocked_secret" ? (
              <ShieldAlert className="h-3 w-3 shrink-0" />
            ) : (
              <Activity className="h-3 w-3 shrink-0" />
            )}
            <span className="truncate font-mono text-[10px]">
              {aiActivity
                ? `${aiActivity.detail}: ${aiActivity.target}`
                : "AI Pulse: Idle"}
            </span>
          </span>

          {vitals && (
            <button
              type="button"
              onClick={() => {
                if (activeSession && !activeSession.sftp_only) {
                  setActiveWorkspaceTab("health");
                }
              }}
              title="Open System Health & Triage"
              className="hidden xl:flex items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums shrink-0 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            >
              <Cpu className="h-3 w-3 text-sky-400" />
              <span>
                Load {vitals.load_avg} · RAM {formatMb(vitals.mem_used_mb)}/
                {formatMb(vitals.mem_total_mb)} · Disk / {vitals.disk_root_pct}
              </span>
            </button>
          )}
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => void openFeedbackIssue(appInfo).catch(() => {})}
            className="hidden sm:flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            title="Report a bug or unsupported SSH setup on GitHub Issues (opens external browser; zero telemetry)"
          >
            <MessageSquarePlus className="h-3 w-3" />
            <span>Feedback</span>
          </button>
          {appInfo && (
            <span className="hidden md:inline font-mono text-[10px]">
              v{appInfo.version} ({appInfo.platform})
            </span>
          )}
          <button
            type="button"
            onClick={toggleTheme}
            className="flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            {theme === "dark" ? (
              <Sun className="h-3 w-3" />
            ) : (
              <Moon className="h-3 w-3" />
            )}
          </button>
        </div>
      </footer>

      {/* Modals */}
      <ConnectDialog />
      <HitlApprovalModal />
      <McpSetupModal />
      <PolicyEditorModal />
      <CommandPalette />
    </div>
  );
}

function CountdownLabel({
  expiresAt,
  onExpired,
}: {
  expiresAt: string;
  onExpired: () => void;
}) {
  const computeRemaining = () =>
    Math.max(0, Math.ceil((Date.parse(expiresAt) - Date.now()) / 1000));
  const [remaining, setRemaining] = useState<number>(computeRemaining);

  useEffect(() => {
    setRemaining(computeRemaining());
    let fired = false;
    const id = setInterval(() => {
      const next = Math.max(
        0,
        Math.ceil((Date.parse(expiresAt) - Date.now()) / 1000)
      );
      setRemaining(next);
      if (next <= 0 && !fired) {
        fired = true;
        clearInterval(id);
        onExpired();
      }
    }, 1000);
    return () => clearInterval(id);
  }, [expiresAt, onExpired]);

  return <>{formatCountdown(remaining)}</>;
}

export default App;
