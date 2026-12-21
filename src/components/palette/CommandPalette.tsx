import { useEffect, useRef, useState } from "react";
import {
  Command,
  Eye,
  Play,
  Plus,
  Radio,
  ScrollText,
  Server,
  Shield,
  Star,
  Terminal,
  Unlock,
} from "lucide-react";

import { listAuditEvents, toggleBreakGlass, triggerHitlDemo } from "@/lib/tauri";
import { ENV_STYLES } from "@/components/shared/envStyles";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";

export function CommandPalette() {
  const {
    showCommandPalette,
    setShowCommandPalette,
    sshHosts,
    hiddenSshHosts,
    savedHosts,
    bookmarks,
    sessions,
    activeSessionId,
    setActiveSessionId,
    openConnectModal,
    setShowMcpModal,
    setShowPolicyModal,
    toggleAiLens,
    toggleTerminal,
    toggleAuditDrawer,
    requestNavigate,
    updateSession,
    setAuditEvents,
  } = useWorkspaceStore();

  const [query, setQuery] = useState("");
  const [activeIdx, setActiveIdx] = useState(0);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    if (showCommandPalette) {
      setQuery("");
      setActiveIdx(0);
    }
  }, [showCommandPalette]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  if (!showCommandPalette) return null;

  const activeSession = sessions.find((s) => s.session_id === activeSessionId);

  const items: {
    id: string;
    label: string;
    hint: string;
    icon: React.ReactNode;
    run: () => void;
  }[] = [
    {
      id: "new-conn",
      label: "New SSH / SFTP Connection",
      hint: "Connect",
      icon: <Plus className="h-3.5 w-3.5 text-primary" />,
      run: () => openConnectModal(null),
    },
    {
      id: "hitl-demo",
      label: "Test HITL Diff Approval & Secret Shield (Dry-Run Demo)",
      hint: "Demo",
      icon: <Play className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />,
      run: () => {
        void triggerHitlDemo(activeSessionId);
      },
    },
    {
      id: "ai-lens",
      label: "Toggle AI Permissions Column (File Explorer)",
      hint: "Ctrl+Shift+L",
      icon: <Eye className="h-3.5 w-3.5 text-ai" />,
      run: () => toggleAiLens(),
    },
    {
      id: "mcp-config",
      label: "Copy Local MCP Server Config (Antigravity / Cursor / Claude)",
      hint: "MCP",
      icon: <Radio className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />,
      run: () => setShowMcpModal(true),
    },
    {
      id: "policy-editor",
      label: "Inspect & Edit AI Access Profiles & Secret Shield",
      hint: "Profiles",
      icon: <Shield className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />,
      run: () => setShowPolicyModal(true),
    },
    {
      id: "terminal",
      label: "Toggle Synced Mini-Terminal (xterm.js)",
      hint: "Ctrl+`",
      icon: <Terminal className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />,
      run: () => toggleTerminal(),
    },
    {
      id: "audit",
      label: "Toggle Audit Drawer",
      hint: "Ctrl+J",
      icon: <ScrollText className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />,
      run: () => {
        toggleAuditDrawer();
        void listAuditEvents(100).then(setAuditEvents).catch(() => {});
      },
    },
  ];

  if (activeSession && activeSession.environment === "prod") {
    items.unshift({
      id: "break-glass",
      label: activeSession.break_glass_expires_at
        ? `Revoke Break-Glass Window on ${activeSession.host_alias}`
        : `Activate 15m Break-Glass Edit Window on ${activeSession.host_alias}`,
      hint: "Ctrl+Shift+B",
      icon: <Unlock className="h-3.5 w-3.5 text-rose-600 dark:text-rose-400" />,
      run: () => {
        void toggleBreakGlass(activeSession.session_id)
          .then(updateSession)
          .catch(() => {});
      },
    });
  }

  if (activeSession) {
    for (const bm of bookmarks) {
      items.push({
        id: `bm-${bm.id}`,
        label: `Jump to Bookmark: ${bm.label} (${bm.remote_path})`,
        hint: "Bookmark",
        icon: <Star className="h-3.5 w-3.5 text-amber-400" />,
        run: () => requestNavigate(activeSession.session_id, bm.remote_path),
      });
    }
  }

  for (const host of savedHosts) {
    const openSession = sessions.find((s) => s.host_alias === host.alias);
    items.push({
      id: `saved-${host.alias}`,
      label: openSession
        ? `Switch to Session: ${host.alias} (${host.user}@${host.hostname}:${host.port})`
        : `Connect Saved: ${host.alias} (${host.user}@${host.hostname}:${host.port})`,
      hint: ENV_STYLES[host.environment].label,
      icon: <Server className="h-3.5 w-3.5 text-emerald-400" />,
      run: () => {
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
      },
    });
  }

  for (const host of sshHosts) {
    if (host.is_git_host || hiddenSshHosts.includes(host.alias)) continue;
    const openSession = sessions.find((s) => s.host_alias === host.alias);
    items.push({
      id: `host-${host.alias}`,
      label: openSession
        ? `Switch to Session: ${host.alias} (${host.user}@${host.hostname}:${host.port})`
        : `Connect SSH Config: ${host.alias} (${host.user}@${host.hostname}:${host.port})`,
      hint: ENV_STYLES[host.inferred_env].label,
      icon: <Server className="h-3.5 w-3.5 text-muted" />,
      run: () => {
        if (openSession) {
          setActiveSessionId(openSession.session_id);
          return;
        }
        openConnectModal(host);
      },
    });
  }

  const filtered = items.filter((item) =>
    item.label.toLowerCase().includes(query.toLowerCase())
  );
  const safeIdx =
    filtered.length > 0 ? Math.min(activeIdx, filtered.length - 1) : 0;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/55 pt-[14vh] p-4"
      onClick={() => setShowCommandPalette(false)}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-lg rounded-lg border bg-surface shadow-2xl overflow-hidden"
      >
        <div className="flex items-center gap-2 border-b px-3 py-2.5">
          <Command className="h-4 w-4 text-muted" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                setShowCommandPalette(false);
              } else if (e.key === "ArrowDown" && filtered.length > 0) {
                e.preventDefault();
                const next = (safeIdx + 1) % filtered.length;
                setActiveIdx(next);
                itemRefs.current[next]?.scrollIntoView({ block: "nearest" });
              } else if (e.key === "ArrowUp" && filtered.length > 0) {
                e.preventDefault();
                const prev = (safeIdx - 1 + filtered.length) % filtered.length;
                setActiveIdx(prev);
                itemRefs.current[prev]?.scrollIntoView({ block: "nearest" });
              } else if (e.key === "Enter" && filtered[safeIdx]) {
                setShowCommandPalette(false);
                filtered[safeIdx].run();
              }
            }}
            placeholder="Type a command, bookmark, SSH host, or policy action..."
            autoFocus
            className="flex-1 bg-transparent text-xs text-foreground outline-none"
          />
          <span className="font-mono text-[10px] text-muted">ESC</span>
        </div>

        <div className="max-h-72 overflow-y-auto p-1.5">
          {filtered.length === 0 ? (
            <div className="p-4 text-center text-xs text-muted">
              No matching actions.
            </div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                ref={(el) => {
                  itemRefs.current[idx] = el;
                }}
                type="button"
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => {
                  setShowCommandPalette(false);
                  item.run();
                }}
                className={
                  idx === safeIdx
                    ? "flex w-full items-center justify-between rounded-md bg-surface-elevated px-2.5 py-2 text-left text-xs text-foreground cursor-pointer"
                    : "flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs hover:bg-surface-elevated cursor-pointer"
                }
              >
                <span className="flex items-center gap-2 truncate">
                  {item.icon}
                  <span className="truncate">{item.label}</span>
                </span>
                <span className="ml-2 shrink-0 font-mono text-[10px] text-muted">
                  {item.hint}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
