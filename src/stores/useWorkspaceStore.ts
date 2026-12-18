import { create } from "zustand";
import type {
  AiActivityEvent,
  AppInfo,
  AuditEvent,
  EnvironmentTier,
  FolderBookmark,
  HitlPromptEvent,
  McpServerInfo,
  PolicyProfile,
  SavedHostProfile,
  SessionSummary,
  SshHostConfig,
  TransferProgressEvent,
} from "@/lib/tauri";

export type ThemeMode = "dark" | "light";
export type WorkspaceTab = "files" | "health" | "docker" | "terminal";

export interface ConnectPrefill extends Partial<SshHostConfig> {
  mode?: "quick_connect" | "edit";
  auth_kind?: "password" | "key_file" | "ssh_agent";
  has_saved_secret?: boolean;
  extra_read_paths?: string[];
  extra_write_paths?: string[];
  mcp_notice?: string;
}

interface WorkspaceState {
  theme: ThemeMode;
  language: "en" | "it";
  appInfo: AppInfo | null;
  mcpInfo: McpServerInfo | null;
  presets: PolicyProfile[];
  sshHosts: SshHostConfig[];
  hiddenSshHosts: string[];
  savedHosts: SavedHostProfile[];
  bookmarks: FolderBookmark[];
  sessions: SessionSummary[];
  activeSessionId: string | null;
  activeWorkspaceTab: WorkspaceTab;
  dirtyEditorSessionId: string | null;
  previewEnv: EnvironmentTier;
  aiLensEnabled: boolean;
  aiActivity: AiActivityEvent | null;
  activeTransfer: TransferProgressEvent | null;
  navigateRequest: { sessionId: string; path: string; seq: number } | null;
  pendingTerminalCmd: { sessionId: string; command: string; seq: number } | null;
  hitlQueue: HitlPromptEvent[];
  auditEvents: AuditEvent[];

  // Modals & Drawers
  showConnectModal: boolean;
  connectPrefill: ConnectPrefill | null;
  showMcpModal: boolean;
  showPolicyModal: boolean;
  policyModalEnv: EnvironmentTier;
  showCommandPalette: boolean;
  showTerminal: boolean;
  showAuditDrawer: boolean;

  toggleTheme: () => void;
  setLanguage: (lang: "en" | "it") => void;
  setAppInfo: (info: AppInfo) => void;
  setMcpInfo: (info: McpServerInfo | null) => void;
  setPresets: (presets: PolicyProfile[]) => void;
  setSshHosts: (hosts: SshHostConfig[]) => void;
  setHiddenSshHosts: (aliases: string[]) => void;
  setSavedHosts: (hosts: SavedHostProfile[]) => void;
  setBookmarks: (bookmarks: FolderBookmark[]) => void;
  upsertSession: (session: SessionSummary) => void;
  updateSession: (session: SessionSummary) => void;
  updateSessionCwd: (sessionId: string, cwd: string) => void;
  updateSessionPinnedPaths: (sessionId: string, pinnedPaths: string[]) => void;
  setSessionDisconnected: (sessionId: string, disconnected: boolean) => void;
  removeSession: (sessionId: string) => void;
  setSessions: (sessions: SessionSummary[]) => void;
  setActiveSessionId: (id: string | null) => void;
  setActiveWorkspaceTab: (tab: WorkspaceTab) => void;
  setDirtyEditorSessionId: (sessionId: string | null) => void;
  setPreviewEnv: (env: EnvironmentTier) => void;
  toggleAiLens: () => void;
  setAiActivity: (ev: AiActivityEvent | null) => void;
  setActiveTransfer: (ev: TransferProgressEvent | null) => void;
  requestNavigate: (sessionId: string, path: string) => void;
  clearNavigateRequest: (seq: number) => void;
  runInTerminal: (sessionId: string, command: string) => void;
  clearPendingTerminalCmd: (seq: number) => void;
  pushHitlRequest: (req: HitlPromptEvent) => void;
  shiftHitlRequest: (requestId: string) => void;
  setAuditEvents: (events: AuditEvent[]) => void;

  openConnectModal: (prefill?: ConnectPrefill | null) => void;
  closeConnectModal: () => void;
  setShowMcpModal: (open: boolean) => void;
  setShowPolicyModal: (open: boolean, env?: EnvironmentTier) => void;
  setShowCommandPalette: (open: boolean) => void;
  toggleTerminal: () => void;
  toggleAuditDrawer: () => void;
}

export const useWorkspaceStore = create<WorkspaceState>((set) => ({
  theme: "dark",
  language: "en",
  appInfo: null,
  mcpInfo: null,
  presets: [],
  sshHosts: [],
  hiddenSshHosts: [],
  savedHosts: [],
  bookmarks: [],
  sessions: [],
  activeSessionId: null,
  activeWorkspaceTab: "files",
  dirtyEditorSessionId: null,
  previewEnv: "dev",
  aiLensEnabled: true,
  aiActivity: null,
  activeTransfer: null,
  navigateRequest: null,
  pendingTerminalCmd: null,
  hitlQueue: [],
  auditEvents: [],

  showConnectModal: false,
  connectPrefill: null,
  showMcpModal: false,
  showPolicyModal: false,
  policyModalEnv: "prod",
  showCommandPalette: false,
  showTerminal: false,
  showAuditDrawer: false,

  toggleTheme: () =>
    set((s) => ({ theme: s.theme === "dark" ? "light" : "dark" })),
  setLanguage: (language) => set({ language }),
  setAppInfo: (appInfo) => set({ appInfo }),
  setMcpInfo: (mcpInfo) => set({ mcpInfo }),
  setPresets: (presets) => set({ presets }),
  setSshHosts: (sshHosts) => set({ sshHosts }),
  setHiddenSshHosts: (hiddenSshHosts) => set({ hiddenSshHosts }),
  setSavedHosts: (savedHosts) => set({ savedHosts }),
  setBookmarks: (bookmarks) => set({ bookmarks }),
  upsertSession: (session) =>
    set((s) => {
      const idx = s.sessions.findIndex(
        (x) => x.session_id === session.session_id
      );
      const next =
        idx >= 0
          ? s.sessions.map((x, i) => (i === idx ? session : x))
          : [...s.sessions, session];
      const switching = s.activeSessionId !== session.session_id;
      return {
        sessions: next,
        activeSessionId: session.session_id,
        activeWorkspaceTab: switching ? "files" : s.activeWorkspaceTab,
      };
    }),
  updateSession: (session) =>
    set((s) => {
      const exists = s.sessions.some((x) => x.session_id === session.session_id);
      if (!exists) return {};
      return {
        sessions: s.sessions.map((x) =>
          x.session_id === session.session_id ? session : x
        ),
      };
    }),
  updateSessionCwd: (sessionId, cwd) =>
    set((s) => ({
      sessions: s.sessions.map((x) =>
        x.session_id === sessionId && x.cwd !== cwd ? { ...x, cwd } : x
      ),
    })),
  updateSessionPinnedPaths: (sessionId, pinnedPaths) =>
    set((s) => ({
      sessions: s.sessions.map((x) =>
        x.session_id === sessionId ? { ...x, pinned_paths: pinnedPaths } : x
      ),
    })),
  setSessionDisconnected: (sessionId, disconnected) =>
    set((s) => ({
      sessions: s.sessions.map((x) =>
        x.session_id === sessionId && Boolean(x.disconnected) !== disconnected
          ? { ...x, disconnected }
          : x
      ),
    })),
  removeSession: (sessionId) =>
    set((s) => {
      const next = s.sessions.filter((x) => x.session_id !== sessionId);
      const activeSessionId =
        s.activeSessionId === sessionId
          ? (next[0]?.session_id ?? null)
          : s.activeSessionId;
      return {
        sessions: next,
        activeSessionId,
        activeWorkspaceTab:
          s.activeSessionId === sessionId ? "files" : s.activeWorkspaceTab,
        dirtyEditorSessionId:
          s.dirtyEditorSessionId === sessionId ? null : s.dirtyEditorSessionId,
      };
    }),
  setSessions: (sessions) => set({ sessions }),
  setActiveSessionId: (activeSessionId) =>
    set((s) => ({
      activeSessionId,
      activeWorkspaceTab:
        s.activeSessionId === activeSessionId ? s.activeWorkspaceTab : "files",
    })),
  setActiveWorkspaceTab: (activeWorkspaceTab) => set({ activeWorkspaceTab }),
  setDirtyEditorSessionId: (dirtyEditorSessionId) => set({ dirtyEditorSessionId }),
  setPreviewEnv: (previewEnv) => set({ previewEnv }),
  toggleAiLens: () => set((s) => ({ aiLensEnabled: !s.aiLensEnabled })),
  setAiActivity: (aiActivity) => set({ aiActivity }),
  setActiveTransfer: (activeTransfer) => set({ activeTransfer }),
  requestNavigate: (sessionId, path) =>
    set((s) => ({
      activeWorkspaceTab: "files",
      navigateRequest: {
        sessionId,
        path,
        seq: (s.navigateRequest?.seq ?? 0) + 1,
      },
    })),
  clearNavigateRequest: (seq) =>
    set((s) =>
      s.navigateRequest?.seq === seq ? { navigateRequest: null } : {}
    ),
  runInTerminal: (sessionId, command) =>
    set((s) => ({
      showTerminal: s.activeWorkspaceTab === "terminal" ? s.showTerminal : true,
      pendingTerminalCmd: {
        sessionId,
        command,
        seq: (s.pendingTerminalCmd?.seq ?? 0) + 1,
      },
    })),
  clearPendingTerminalCmd: (seq) =>
    set((s) =>
      s.pendingTerminalCmd?.seq === seq ? { pendingTerminalCmd: null } : {}
    ),
  pushHitlRequest: (req) =>
    set((s) =>
      s.hitlQueue.some((r) => r.request.id === req.request.id)
        ? {}
        : { hitlQueue: [...s.hitlQueue, req] }
    ),
  shiftHitlRequest: (requestId) =>
    set((s) => ({
      hitlQueue: s.hitlQueue.filter((r) => r.request.id !== requestId),
    })),
  setAuditEvents: (auditEvents) => set({ auditEvents }),

  openConnectModal: (prefill = null) =>
    set({ showConnectModal: true, connectPrefill: prefill }),
  closeConnectModal: () =>
    set({ showConnectModal: false, connectPrefill: null }),
  setShowMcpModal: (showMcpModal) => set({ showMcpModal }),
  setShowPolicyModal: (showPolicyModal, env) =>
    set((s) => ({
      showPolicyModal,
      policyModalEnv: env ?? s.policyModalEnv,
    })),
  setShowCommandPalette: (showCommandPalette) => set({ showCommandPalette }),
  toggleTerminal: () => set((s) => ({ showTerminal: !s.showTerminal })),
  toggleAuditDrawer: () =>
    set((s) => ({ showAuditDrawer: !s.showAuditDrawer })),
}));
