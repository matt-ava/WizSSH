import { lazy, Suspense, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open as openFileDialog, save as saveFileDialog } from "@tauri-apps/plugin-dialog";
import {
  AlignJustify,
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ChevronRight,
  Copy,
  Database,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileArchive,
  FileCode2,
  FileImage,
  FileKey2,
  FilePlus,
  FileTerminal,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  KeyRound,
  LayoutGrid,
  Link2,
  List,
  Pin,
  Play,
  RefreshCw,
  ScrollText,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Star,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";

import {
  addBookmark,
  cancelTransfer,
  evaluatePathsBatch,
  getContextActions,
  isTauriRuntime,
  listBookmarks,
  removeBookmark,
  setSudoPassword,
  sftpChmod,
  sftpDownloadFile,
  sftpListDir,
  sftpMkdir,
  sftpReadFileSafe,
  sftpReadFileTail,
  sftpRemove,
  sftpRename,
  sftpUploadFile,
  sshExecCommand,
  sshFolderSizes,
  sshSearchFiles,
  togglePinPath,
  updateActiveContext,
  type ContextAction,
  type PathAccessVerdict,
  type RemoteDirEntry,
  type SessionSummary,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { formatBytes } from "@/components/shared/envStyles";

const QuickEditorModal = lazy(() =>
  import("@/components/editor/QuickEditorModal").then((m) => ({
    default: m.QuickEditorModal,
  }))
);

interface FileExplorerProps {
  session: SessionSummary;
  isActiveTab?: boolean;
  onRefreshAudit: () => void;
}

type SortField = "name" | "mode" | "size" | "mtime";
type SortDir = "asc" | "desc";
type ViewMode = "details" | "compact" | "grid";

const VIEW_MODE_STORAGE_KEY = "wizssh.explorer.viewMode";

function loadInitialViewMode(): ViewMode {
  try {
    const saved = window.localStorage.getItem(VIEW_MODE_STORAGE_KEY);
    if (saved === "details" || saved === "compact" || saved === "grid") {
      return saved;
    }
  } catch {
    // localStorage unavailable
  }
  return "details";
}

function renderEntryIcon(
  entry: RemoteDirEntry,
  verdict: PathAccessVerdict,
  className: string
) {
  if (entry.is_dir) {
    return <Folder className={cn(className, "shrink-0 text-sky-400")} />;
  }
  if (verdict === "secret_blocked") {
    return <FileKey2 className={cn(className, "shrink-0 text-rose-400")} />;
  }
  const lower = entry.name.toLowerCase();
  if (
    lower.endsWith(".sh") ||
    lower.endsWith(".bash") ||
    lower.endsWith(".zsh") ||
    lower.endsWith(".fish") ||
    lower.endsWith(".ps1")
  ) {
    return <FileTerminal className={cn(className, "shrink-0 text-amber-400")} />;
  }
  if (
    lower.endsWith(".zip") ||
    lower.endsWith(".tar") ||
    lower.endsWith(".gz") ||
    lower.endsWith(".tgz") ||
    lower.endsWith(".bz2") ||
    lower.endsWith(".xz") ||
    lower.endsWith(".7z") ||
    lower.endsWith(".rar") ||
    lower.endsWith(".zst")
  ) {
    return <FileArchive className={cn(className, "shrink-0 text-purple-400")} />;
  }
  if (
    lower.endsWith(".png") ||
    lower.endsWith(".jpg") ||
    lower.endsWith(".jpeg") ||
    lower.endsWith(".gif") ||
    lower.endsWith(".webp") ||
    lower.endsWith(".svg") ||
    lower.endsWith(".ico") ||
    lower.endsWith(".bmp")
  ) {
    return <FileImage className={cn(className, "shrink-0 text-cyan-400")} />;
  }
  if (
    lower.endsWith(".db") ||
    lower.endsWith(".sqlite") ||
    lower.endsWith(".sqlite3") ||
    lower.endsWith(".sql")
  ) {
    return <Database className={cn(className, "shrink-0 text-amber-300")} />;
  }
  if (lower.endsWith(".log") || lower.endsWith(".out")) {
    return <ScrollText className={cn(className, "shrink-0 text-sky-300")} />;
  }
  if (
    lower.endsWith(".conf") ||
    lower.endsWith(".cfg") ||
    lower.endsWith(".ini") ||
    lower.endsWith(".toml") ||
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml") ||
    lower.endsWith(".json") ||
    lower.endsWith(".xml") ||
    lower.endsWith(".js") ||
    lower.endsWith(".ts") ||
    lower.endsWith(".tsx") ||
    lower.endsWith(".jsx") ||
    lower.endsWith(".py") ||
    lower.endsWith(".rs") ||
    lower.endsWith(".go") ||
    lower.endsWith(".rb") ||
    lower.endsWith(".php") ||
    lower.endsWith(".html") ||
    lower.endsWith(".css") ||
    lower.endsWith(".md") ||
    lower === "dockerfile" ||
    lower.startsWith("dockerfile.") ||
    lower === "makefile"
  ) {
    return <FileCode2 className={cn(className, "shrink-0 text-emerald-400")} />;
  }
  return <FileText className={cn(className, "shrink-0 text-muted")} />;
}

type InlineDialog =
  | { kind: "new_file"; name: string }
  | { kind: "new_folder"; name: string; useSudo: boolean }
  | { kind: "rename"; entry: RemoteDirEntry; newName: string; useSudo: boolean }
  | { kind: "chmod"; entries: RemoteDirEntry[]; mode: string; useSudo: boolean }
  | { kind: "delete"; entries: RemoteDirEntry[]; useSudo: boolean }
  | { kind: "edit_command"; action: ContextAction; command: string }
  | {
      kind: "sudo_retry";
      title: string;
      commandPreview: string;
      password: string;
      error?: string | null;
      retry: () => Promise<void>;
    };

function formatMtime(mtime: number | null): string {
  if (!mtime) return "—";
  const d = new Date(mtime * 1000);
  if (Number.isNaN(d.getTime())) return "—";
  const now = new Date();
  const sameYear = d.getFullYear() === now.getFullYear();
  if (sameYear) {
    return d.toLocaleString(undefined, {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  }
  return d.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}

function isPermissionDeniedError(err: unknown): boolean {
  const msg = String(err).toLowerCase();
  return (
    msg.includes("permission denied") ||
    msg.includes("permissiondenied") ||
    msg.includes("sudo password required")
  );
}

const NAME_COLLATOR = new Intl.Collator(undefined, {
  sensitivity: "base",
  numeric: true,
});

function normalizePosixPath(raw: string): string {
  const parts: string[] = [];
  for (const seg of raw.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") parts.pop();
    else parts.push(seg);
  }
  return parts.length === 0 ? "/" : `/${parts.join("/")}`;
}

function joinPosix(dir: string, name: string): string {
  const cleanName = name.replace(/^\/+/, "");
  return dir === "/" ? `/${cleanName}` : `${dir}/${cleanName}`;
}

export function FileExplorer({
  session,
  isActiveTab = true,
  onRefreshAudit,
}: FileExplorerProps) {
  const {
    aiLensEnabled,
    toggleAiLens,
    aiActivity,
    activeTransfer,
    bookmarks,
    presets,
    navigateRequest,
    clearNavigateRequest,
    updateSession,
    updateSessionPinnedPaths,
    updateSessionCwd,
    setBookmarks,
  } = useWorkspaceStore();

  const [cwd, setCwd] = useState(session.cwd || "/");
  const [editingPath, setEditingPath] = useState(false);
  const [pathInput, setPathInput] = useState(session.cwd || "/");
  const [filterText, setFilterText] = useState("");
  const [entries, setEntries] = useState<RemoteDirEntry[]>([]);
  const [verdicts, setVerdicts] = useState<Record<string, PathAccessVerdict>>(
    {}
  );
  const [selected, setSelected] = useState<RemoteDirEntry | null>(null);
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(new Set());
  const [anchorPath, setAnchorPath] = useState<string | null>(null);
  const [showHidden, setShowHidden] = useState(true);
  const [viewMode, setViewMode] = useState<ViewMode>(loadInitialViewMode);
  const [listWidth, setListWidth] = useState(800);
  const [navHistory, setNavHistory] = useState<{
    stack: string[];
    index: number;
  }>(() => ({
    stack: [normalizePosixPath(session.cwd || "/")],
    index: 0,
  }));
  const [sortBy, setSortBy] = useState<SortField>("name");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  const [isDragOver, setIsDragOver] = useState(false);
  const [marquee, setMarquee] = useState<{
    startX: number;
    startY: number;
    curX: number;
    curY: number;
    active: boolean;
  } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoToast, setInfoToast] = useState<string | null>(null);
  const [folderSizes, setFolderSizes] = useState<Record<string, number>>({});
  const [loadingFolderSizes, setLoadingFolderSizes] = useState(false);
  const [loadingSingleFolders, setLoadingSingleFolders] = useState<
    Record<string, boolean>
  >({});

  // Quick Look (`Space`) + Live Log Tailer
  const [quickLook, setQuickLook] = useState<{
    entry: RemoteDirEntry;
    content: string;
    filter: string;
    following: boolean;
    truncated: boolean;
    totalBytes: number;
  } | null>(null);

  // Quick Editor modal (CodeMirror 6)
  const [editorState, setEditorState] = useState<{
    path: string;
    content: string;
    initialSha256?: string | null;
    hadInvalidUtf8?: boolean;
    isNewFile: boolean;
    readOnly?: boolean;
    truncatedTotalBytes?: number | null;
  } | null>(null);

  // Native-style React dialogs
  const [dialog, setDialog] = useState<InlineDialog | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);

  // Context Menu with viewport clamping
  const [ctxMenu, setCtxMenu] = useState<{
    x: number;
    y: number;
    entry: RemoteDirEntry | null;
    actions: ContextAction[];
  } | null>(null);
  const [cmdOutput, setCmdOutput] = useState<string | null>(null);
  const [showDeepSearch, setShowDeepSearch] = useState(false);
  const [deepQuery, setDeepQuery] = useState("");
  const [deepMode, setDeepMode] = useState<"name" | "content">("name");
  const [deepResults, setDeepResults] = useState<string[]>([]);
  const [deepSearching, setDeepSearching] = useState(false);

  const listParentRef = useRef<HTMLDivElement | null>(null);
  const pathInputRef = useRef<HTMLInputElement | null>(null);
  const filterInputRef = useRef<HTMLInputElement | null>(null);
  const marqueeSeedRef = useRef<Set<string>>(new Set());
  const suppressNextClickRef = useRef(false);
  const navHistoryRef = useRef(navHistory);
  navHistoryRef.current = navHistory;
  const pendingFocusPathRef = useRef<string | null>(null);
  const loadSeqRef = useRef(0);
  const dirSizeSeqRef = useRef(0);
  const isActiveTabRef = useRef(isActiveTab);
  isActiveTabRef.current = isActiveTab;

  useEffect(() => {
    try {
      window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, viewMode);
    } catch {
      // ignore storage quota/privacy errors
    }
  }, [viewMode]);

  useEffect(() => {
    const el = listParentRef.current;
    if (!el) return;
    setListWidth(el.clientWidth || 800);
    const ro = new ResizeObserver((items) => {
      const w = items[0]?.contentRect.width;
      if (w && w > 0) setListWidth(w);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const deferredFilterText = useDeferredValue(filterText);

  const visibleEntries = useMemo(() => {
    const q = deferredFilterText.trim().toLowerCase();
    const filtered = entries.filter((e) => {
      if (!showHidden && e.name.startsWith(".")) return false;
      if (q && !e.name.toLowerCase().includes(q)) return false;
      return true;
    });
    const dirFactor = sortDir === "asc" ? 1 : -1;
    return [...filtered].sort((a, b) => {
      // Keep folders grouped first when sorting by name
      if (sortBy === "name" && a.is_dir !== b.is_dir) {
        return a.is_dir ? -1 : 1;
      }
      let cmp = 0;
      if (sortBy === "name") {
        cmp = NAME_COLLATOR.compare(a.name, b.name);
      } else if (sortBy === "mode") {
        cmp = a.mode_octal.localeCompare(b.mode_octal);
      } else if (sortBy === "size") {
        const aSize = a.is_dir ? (folderSizes[a.path] ?? -1) : a.size;
        const bSize = b.is_dir ? (folderSizes[b.path] ?? -1) : b.size;
        cmp = aSize - bSize;
      } else if (sortBy === "mtime") {
        cmp = (a.mtime ?? 0) - (b.mtime ?? 0);
      }
      if (cmp !== 0) return cmp * dirFactor;
      return NAME_COLLATOR.compare(a.name, b.name);
    });
  }, [entries, deferredFilterText, showHidden, sortBy, sortDir, folderSizes]);

  const selectedEntries = useMemo(
    () => entries.filter((e) => selectedPaths.has(e.path)),
    [entries, selectedPaths]
  );

  const toggleSort = (field: SortField) => {
    if (sortBy === field) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(field);
      setSortDir(field === "mtime" || field === "size" ? "desc" : "asc");
    }
  };

  const selectSingle = useCallback(
    (entry: RemoteDirEntry) => {
      setSelected(entry);
      setSelectedPaths(new Set([entry.path]));
      setAnchorPath(entry.path);
      void updateActiveContext(session.session_id, cwd, entry.path);
    },
    [session.session_id, cwd]
  );

  const handleRowClick = (e: React.MouseEvent, entry: RemoteDirEntry) => {
    e.stopPropagation();
    if (suppressNextClickRef.current) {
      suppressNextClickRef.current = false;
      return;
    }
    const mod = e.ctrlKey || e.metaKey;
    if (e.shiftKey && anchorPath) {
      const aIdx = visibleEntries.findIndex((it) => it.path === anchorPath);
      const bIdx = visibleEntries.findIndex((it) => it.path === entry.path);
      if (aIdx !== -1 && bIdx !== -1) {
        const [from, to] = aIdx <= bIdx ? [aIdx, bIdx] : [bIdx, aIdx];
        const next = new Set(mod ? selectedPaths : []);
        for (let i = from; i <= to; i++) {
          next.add(visibleEntries[i].path);
        }
        setSelectedPaths(next);
        setSelected(entry);
        void updateActiveContext(session.session_id, cwd, entry.path);
        return;
      }
    }
    if (mod) {
      const next = new Set(selectedPaths);
      if (next.has(entry.path)) {
        next.delete(entry.path);
      } else {
        next.add(entry.path);
      }
      setSelectedPaths(next);
      setSelected(entry);
      setAnchorPath(entry.path);
      void updateActiveContext(session.session_id, cwd, entry.path);
      return;
    }
    selectSingle(entry);
  };

  // Windows Explorer-style rubber-band (marquee) drag selection
  const handleListMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    const container = listParentRef.current;
    if (!container) return;
    const rect = container.getBoundingClientRect();
    // Ignore clicks on the vertical or horizontal scrollbar tracks
    if (
      e.clientX - rect.left >= container.clientWidth ||
      e.clientY - rect.top >= container.clientHeight
    ) {
      return;
    }
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top + container.scrollTop;
    marqueeSeedRef.current =
      e.ctrlKey || e.metaKey ? new Set(selectedPaths) : new Set();
    setMarquee({ startX: x, startY: y, curX: x, curY: y, active: false });
  };

  const gridCols = Math.max(2, Math.floor((listWidth - 24) / 148));
  const rowHeight =
    viewMode === "details" ? 30 : viewMode === "compact" ? 23 : 96;
  const virtualRowCount =
    viewMode === "grid"
      ? Math.ceil(visibleEntries.length / gridCols)
      : visibleEntries.length;

  useEffect(() => {
    if (!marquee) return;

    const onMouseMove = (e: MouseEvent) => {
      const container = listParentRef.current;
      if (!container) return;
      const rect = container.getBoundingClientRect();
      const curX = Math.max(0, Math.min(e.clientX - rect.left, rect.width));
      const curY = Math.max(
        0,
        Math.min(e.clientY - rect.top + container.scrollTop, container.scrollHeight)
      );

      setMarquee((prev) => {
        if (!prev) return null;
        const movedEnough =
          prev.active ||
          Math.hypot(curX - prev.startX, curY - prev.startY) >= 6;
        if (movedEnough) {
          const topY = Math.min(prev.startY, curY);
          const bottomY = Math.max(prev.startY, curY);
          const next = new Set(marqueeSeedRef.current);
          let lastTouched: RemoteDirEntry | null = null;
          let firstMatchedIdx: number | null = null;

          if (viewMode === "grid") {
            const leftX = Math.min(prev.startX, curX);
            const rightX = Math.max(prev.startX, curX);
            const leftPad = 12;
            const colWidth = Math.max(1, (rect.width - 24) / gridCols);
            const topRow = Math.max(0, Math.floor(Math.max(0, topY - 8) / rowHeight));
            const bottomRow = Math.max(
              0,
              Math.floor(Math.max(0, bottomY - 8) / rowHeight)
            );
            const leftCol = Math.max(
              0,
              Math.min(gridCols - 1, Math.floor((leftX - leftPad) / colWidth))
            );
            const rightCol = Math.max(
              0,
              Math.min(gridCols - 1, Math.floor((rightX - leftPad) / colWidth))
            );
            for (let r = topRow; r <= bottomRow; r++) {
              for (let c = leftCol; c <= rightCol; c++) {
                const idx = r * gridCols + c;
                const it = visibleEntries[idx];
                if (it) {
                  if (firstMatchedIdx === null) firstMatchedIdx = idx;
                  next.add(it.path);
                  lastTouched = it;
                }
              }
            }
          } else {
            const firstIdx = Math.max(0, Math.floor(topY / rowHeight));
            const lastIdx = Math.min(
              visibleEntries.length - 1,
              Math.floor(bottomY / rowHeight)
            );
            firstMatchedIdx = firstIdx;
            for (let i = firstIdx; i <= lastIdx; i++) {
              const it = visibleEntries[i];
              if (it) {
                next.add(it.path);
                lastTouched = it;
              }
            }
          }

          setSelectedPaths(next);
          if (lastTouched) {
            setSelected(lastTouched);
            setAnchorPath(
              (firstMatchedIdx !== null
                ? visibleEntries[firstMatchedIdx]?.path
                : null) ?? lastTouched.path
            );
          }
        }
        return { ...prev, curX, curY, active: movedEnough };
      });
    };

    const onMouseUp = () => {
      setMarquee((prev) => {
        if (prev?.active) {
          suppressNextClickRef.current = true;
          setTimeout(() => {
            suppressNextClickRef.current = false;
          }, 0);
        }
        return null;
      });
    };

    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);
    window.addEventListener("blur", onMouseUp);
    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
      window.removeEventListener("blur", onMouseUp);
    };
  }, [Boolean(marquee), visibleEntries, viewMode, gridCols, rowHeight]);

  const rowVirtualizer = useVirtualizer({
    count: virtualRowCount,
    getScrollElement: () => listParentRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
  });

  useEffect(() => {
    rowVirtualizer.measure();
  }, [viewMode, gridCols, rowVirtualizer]);

  const isBookmarked = bookmarks.some((b) => b.remote_path === cwd);
  const bgActive = Boolean(session.break_glass_expires_at);
  const extraReadKey = session.extra_read_paths.join("\0");
  const extraWriteKey = session.extra_write_paths.join("\0");

  // SFTP directory loading is strictly decoupled from Break-Glass / policy verdict evaluation
  const loadDirectory = useCallback(
    async (
      targetPath: string,
      opts?: { recordHistory?: boolean; focusPath?: string }
    ) => {
      const seq = ++loadSeqRef.current;
      const normalized = normalizePosixPath(targetPath || "/");
      setLoading(true);
      setError(null);
      try {
        const list = await sftpListDir(session.session_id, normalized);
        if (seq !== loadSeqRef.current) return;
        setCwd(normalized);
        setPathInput(normalized);
        updateSessionCwd(session.session_id, normalized);
        if (opts?.recordHistory !== false) {
          setNavHistory((prev) => {
            if (prev.stack[prev.index] === normalized) return prev;
            const nextStack = [...prev.stack.slice(0, prev.index + 1), normalized];
            return { stack: nextStack, index: nextStack.length - 1 };
          });
        }
        if (opts?.focusPath) {
          const normFocus = normalizePosixPath(opts.focusPath);
          pendingFocusPathRef.current = normFocus;
          const baseName = normFocus.split("/").pop() || "";
          if (baseName.startsWith(".")) {
            setShowHidden(true);
          }
        }
        setFilterText("");
        setEntries(list);
        setSelected(null);
        setSelectedPaths(new Set());
        setAnchorPath(null);
      } catch (err) {
        if (seq !== loadSeqRef.current) return;
        setError(String(err));
      } finally {
        if (seq === loadSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [session.session_id, updateSessionCwd]
  );

  // Focus & scroll to pending Deep Search target once entries finish loading
  useEffect(() => {
    const focusTarget = pendingFocusPathRef.current;
    if (!focusTarget) return;
    const idx = visibleEntries.findIndex((it) => it.path === focusTarget);
    if (idx === -1) return;
    pendingFocusPathRef.current = null;
    selectSingle(visibleEntries[idx]);
    const targetRow = viewMode === "grid" ? Math.floor(idx / gridCols) : idx;
    rowVirtualizer.scrollToIndex(targetRow, { align: "center" });
  }, [entries, visibleEntries, viewMode, gridCols, selectSingle, rowVirtualizer]);

  // Reload remote directory ONLY when switching to a different SSH session
  useEffect(() => {
    const initial = normalizePosixPath(session.cwd || "/");
    setNavHistory({ stack: [initial], index: 0 });
    void loadDirectory(initial, { recordHistory: false });
  }, [session.session_id, loadDirectory]);

  // Batch-evaluate AI Lens verdicts ONLY when AI Lens is enabled
  useEffect(() => {
    if (!aiLensEnabled || entries.length === 0) {
      setVerdicts({});
      return;
    }
    let cancelled = false;
    const paths = entries.map((e) => e.path);
    void evaluatePathsBatch(
      session.policy_id,
      paths,
      bgActive,
      session.extra_read_paths,
      session.extra_write_paths
    )
      .then((results) => {
        if (cancelled) return;
        const map: Record<string, PathAccessVerdict> = {};
        for (let i = 0; i < paths.length; i++) {
          if (results[i]) map[paths[i]] = results[i];
        }
        setVerdicts(map);
      })
      .catch(() => {
        if (!cancelled) setVerdicts({});
      });
    return () => {
      cancelled = true;
    };
  }, [
    aiLensEnabled,
    entries,
    session.policy_id,
    bgActive,
    extraReadKey,
    extraWriteKey,
    presets,
  ]);

  // Measure visible folder sizes in background using bounded `du -sk` (max 40 folders, skipped on / and virtual fs)
  useEffect(() => {
    const seq = ++dirSizeSeqRef.current;
    setFolderSizes({});
    setLoadingSingleFolders({});

    if (session.sftp_only || entries.length === 0) {
      setLoadingFolderSizes(false);
      return;
    }
    const cleanCwd = normalizePosixPath(cwd);
    if (
      cleanCwd === "/" ||
      cleanCwd === "/proc" ||
      cleanCwd === "/sys" ||
      cleanCwd === "/dev" ||
      cleanCwd.startsWith("/proc/") ||
      cleanCwd.startsWith("/sys/") ||
      cleanCwd.startsWith("/dev/")
    ) {
      setLoadingFolderSizes(false);
      return;
    }

    const dirNames = entries
      .filter((e) => e.is_dir && !e.is_symlink)
      .map((e) => e.name);
    if (dirNames.length === 0 || dirNames.length > 40) {
      setLoadingFolderSizes(false);
      return;
    }

    let cancelled = false;
    setLoadingFolderSizes(true);
    void sshFolderSizes(session.session_id, cleanCwd, dirNames)
      .then((map) => {
        if (!cancelled && dirSizeSeqRef.current === seq) {
          setFolderSizes(map);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled && dirSizeSeqRef.current === seq) {
          setLoadingFolderSizes(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [session.session_id, session.sftp_only, cwd, entries]);

  const measureSingleFolder = useCallback(
    async (entry: RemoteDirEntry) => {
      if (session.sftp_only || !entry.is_dir) return;
      const cleanCwd = normalizePosixPath(cwd);
      const seq = dirSizeSeqRef.current;
      setLoadingSingleFolders((prev) => ({ ...prev, [entry.path]: true }));
      try {
        const map = await sshFolderSizes(session.session_id, cleanCwd, [entry.name]);
        if (dirSizeSeqRef.current === seq && Object.keys(map).length > 0) {
          setFolderSizes((prev) => ({ ...prev, ...map }));
        }
      } catch {
        // ignore timeout / permission errors
      } finally {
        if (dirSizeSeqRef.current === seq) {
          setLoadingSingleFolders((prev) => {
            const next = { ...prev };
            delete next[entry.path];
            return next;
          });
        }
      }
    },
    [session.session_id, session.sftp_only, cwd]
  );

  // Honor external navigation requests (e.g. Sidebar Bookmarks or Command Palette)
  useEffect(() => {
    if (navigateRequest && navigateRequest.sessionId === session.session_id) {
      const target = navigateRequest.path;
      const seq = navigateRequest.seq;
      clearNavigateRequest(seq);
      void loadDirectory(target);
    }
  }, [navigateRequest, session.session_id, clearNavigateRequest, loadDirectory]);

  // Live Log Tailer polling when Follow is enabled in Quick Look (streaming SFTP tail seek!)
  useEffect(() => {
    if (!quickLook?.following) return;
    const timer = setInterval(() => {
      void (async () => {
        try {
          const res = await sftpReadFileTail(
            session.session_id,
            quickLook.entry.path,
            64 * 1024
          );
          if (!res.is_binary) {
            setQuickLook((prev) =>
              prev
                ? {
                    ...prev,
                    content: res.content,
                    truncated: res.truncated,
                    totalBytes: res.total_bytes,
                  }
                : null
            );
          }
        } catch {
          // ignore transient read error
        }
      })();
    }, 2000);
    return () => clearInterval(timer);
  }, [quickLook?.following, quickLook?.entry.path, session.session_id]);

  const keyHandlerRef = useRef<(e: KeyboardEvent) => void>(() => {});
  keyHandlerRef.current = (e: KeyboardEvent) => {
    if (!isActiveTabRef.current || dialog || editorState) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest(".xterm")) return;
    if (
      target &&
      (target.tagName === "INPUT" ||
        target.tagName === "TEXTAREA" ||
        target.tagName === "SELECT" ||
        target.isContentEditable)
    ) {
      if (e.key === "Escape") {
        target.blur();
        setFilterText("");
      }
      return;
    }

    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === "l") {
      e.preventDefault();
      setEditingPath(true);
      setTimeout(() => pathInputRef.current?.select(), 20);
    } else if (mod && e.key.toLowerCase() === "a") {
      e.preventDefault();
      setSelectedPaths(new Set(visibleEntries.map((it) => it.path)));
      if (visibleEntries[0]) {
        setSelected(visibleEntries[0]);
        setAnchorPath(visibleEntries[0].path);
      }
    } else if (mod && e.key.toLowerCase() === "h") {
      e.preventDefault();
      setShowHidden((v) => !v);
    } else if (e.altKey && e.key === "ArrowLeft") {
      e.preventDefault();
      goBack();
    } else if (e.altKey && e.key === "ArrowRight") {
      e.preventDefault();
      goForward();
    } else if (
      (e.key === "ArrowDown" ||
        e.key === "ArrowUp" ||
        (viewMode === "grid" &&
          !e.altKey &&
          (e.key === "ArrowLeft" || e.key === "ArrowRight")) ||
        e.key === "Home" ||
        e.key === "End") &&
      visibleEntries.length > 0
    ) {
      e.preventDefault();
      const curIdx = selected
        ? visibleEntries.findIndex((it) => it.path === selected.path)
        : -1;
      const step = viewMode === "grid" ? gridCols : 1;
      let nextIdx = 0;
      if (e.key === "ArrowDown") {
        nextIdx =
          curIdx < 0
            ? 0
            : Math.min(visibleEntries.length - 1, curIdx + step);
      } else if (e.key === "ArrowUp") {
        nextIdx =
          curIdx < 0
            ? visibleEntries.length - 1
            : Math.max(0, curIdx - step);
      } else if (e.key === "ArrowRight") {
        nextIdx =
          curIdx < 0 ? 0 : Math.min(visibleEntries.length - 1, curIdx + 1);
      } else if (e.key === "ArrowLeft") {
        nextIdx =
          curIdx < 0 ? visibleEntries.length - 1 : Math.max(0, curIdx - 1);
      } else if (e.key === "Home") {
        nextIdx = 0;
      } else {
        nextIdx = visibleEntries.length - 1;
      }
      const nextEntry = visibleEntries[nextIdx];
      if (nextEntry) {
        if (e.shiftKey) {
          const anchor = anchorPath ?? selected?.path ?? nextEntry.path;
          const aIdx = visibleEntries.findIndex((it) => it.path === anchor);
          if (aIdx !== -1) {
            const [from, to] = aIdx <= nextIdx ? [aIdx, nextIdx] : [nextIdx, aIdx];
            const nextSet = new Set<string>();
            for (let i = from; i <= to; i++) {
              nextSet.add(visibleEntries[i].path);
            }
            setSelectedPaths(nextSet);
            setSelected(nextEntry);
            setAnchorPath(anchor);
            void updateActiveContext(session.session_id, cwd, nextEntry.path);
          } else {
            selectSingle(nextEntry);
          }
        } else {
          selectSingle(nextEntry);
        }
        const scrollRow =
          viewMode === "grid" ? Math.floor(nextIdx / gridCols) : nextIdx;
        rowVirtualizer.scrollToIndex(scrollRow, { align: "auto" });
      }
    } else if (e.key === "/" && !mod) {
      e.preventDefault();
      filterInputRef.current?.focus();
    } else if (e.key === " " && selected && !selected.is_dir) {
      e.preventDefault();
      void openQuickLook(selected);
    } else if (e.key.toLowerCase() === "p" && !mod && (selectedEntries.length > 0 || selected)) {
      e.preventDefault();
      if (selectedEntries.length > 1) {
        void handleBatchPin(selectedEntries);
      } else if (selected) {
        void handleTogglePin(selected.path);
      }
    } else if (e.key === "F2" && selected) {
      e.preventDefault();
      setDialog({
        kind: "rename",
        entry: selected,
        newName: selected.name,
        useSudo: false,
      });
    } else if (e.key === "Delete" && (selectedEntries.length > 0 || selected)) {
      e.preventDefault();
      const targets =
        selectedEntries.length > 0
          ? selectedEntries
          : selected
            ? [selected]
            : [];
      if (targets.length > 0) {
        setDialog({ kind: "delete", entries: targets, useSudo: false });
      }
    } else if (e.key === "Enter" && selected) {
      e.preventDefault();
      if (selected.is_dir) {
        void loadDirectory(selected.path);
      } else {
        void openEditor(selected);
      }
    } else if (e.key === "Backspace" && !editingPath) {
      e.preventDefault();
      goParent();
    } else if (e.key === "Escape") {
      if (ctxMenu) setCtxMenu(null);
      else if (quickLook) setQuickLook(null);
      else if (selectedPaths.size > 0) {
        setSelectedPaths(new Set());
        setSelected(null);
        setAnchorPath(null);
      }
    }
  };

  // Keyboard ergonomics: ArrowUp/Down/Home/End, Ctrl+A, Ctrl+H, Ctrl+L, `/` filter, Space Quick Look, P pin, Enter open, F2 rename, Delete
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => keyHandlerRef.current(e);
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const flashToast = (msg: string) => {
    setInfoToast(msg);
    setTimeout(() => setInfoToast(null), 2600);
  };

  const canGoBack = navHistory.index > 0;
  const canGoForward = navHistory.index < navHistory.stack.length - 1;

  const goBack = () => {
    const { stack, index } = navHistoryRef.current;
    if (index <= 0) return;
    const nextIdx = index - 1;
    setNavHistory({ stack, index: nextIdx });
    void loadDirectory(stack[nextIdx], { recordHistory: false });
  };

  const goForward = () => {
    const { stack, index } = navHistoryRef.current;
    if (index >= stack.length - 1) return;
    const nextIdx = index + 1;
    setNavHistory({ stack, index: nextIdx });
    void loadDirectory(stack[nextIdx], { recordHistory: false });
  };

  const goParent = () => {
    if (cwd === "/") return;
    const parts = cwd.split("/").filter(Boolean);
    parts.pop();
    const parent = parts.length === 0 ? "/" : `/${parts.join("/")}`;
    void loadDirectory(parent);
  };

  const openEditorByPath = async (remotePath: string) => {
    const norm = normalizePosixPath(remotePath);
    const existing = entries.find((e) => e.path === norm);
    if (existing && !existing.is_dir) {
      await openEditor(existing);
      return;
    }
    setError(null);
    try {
      const res = await sftpReadFileSafe(session.session_id, norm, 1024 * 1024);
      const name = norm.split("/").pop() || norm;
      if (res.is_binary) {
        setError(
          `${name} appears to be a binary file (${formatBytes(res.total_bytes)}) — use Download instead of the text editor.`
        );
        return;
      }
      setEditorState({
        path: norm,
        content: res.content,
        initialSha256: res.sha256,
        hadInvalidUtf8: res.had_invalid_utf8,
        isNewFile: false,
        readOnly: res.truncated,
        truncatedTotalBytes: res.truncated ? res.total_bytes : null,
      });
    } catch (err) {
      setError(String(err));
    }
  };

  const openEditor = async (entry: RemoteDirEntry) => {
    setError(null);
    try {
      const res = await sftpReadFileSafe(
        session.session_id,
        entry.path,
        1024 * 1024
      );
      if (res.is_binary) {
        setError(
          `${entry.name} appears to be a binary file (${formatBytes(res.total_bytes)}) — use Download instead of the text editor.`
        );
        return;
      }
      setEditorState({
        path: entry.path,
        content: res.content,
        initialSha256: res.sha256,
        hadInvalidUtf8: res.had_invalid_utf8,
        isNewFile: false,
        readOnly: res.truncated,
        truncatedTotalBytes: res.truncated ? res.total_bytes : null,
      });
    } catch (err) {
      setError(String(err));
    }
  };

  const openQuickLook = async (entry: RemoteDirEntry) => {
    setError(null);
    try {
      const isLog = entry.name.endsWith(".log");
      const res = isLog
        ? await sftpReadFileTail(session.session_id, entry.path, 64 * 1024)
        : await sftpReadFileSafe(session.session_id, entry.path, 256 * 1024);
      if (res.is_binary) {
        setError(
          `${entry.name} is a binary file (${formatBytes(res.total_bytes)}) — Quick Look supports text files only.`
        );
        return;
      }
      setQuickLook({
        entry,
        content: res.content,
        filter: "",
        following: isLog,
        truncated: res.truncated,
        totalBytes: res.total_bytes,
      });
    } catch (err) {
      setError(String(err));
    }
  };

  const handleTogglePin = async (path: string) => {
    try {
      const pins = await togglePinPath(session.session_id, path);
      updateSessionPinnedPaths(session.session_id, pins);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleToggleBookmark = async () => {
    try {
      if (isBookmarked) {
        await removeBookmark(session.host_alias, cwd);
      } else {
        const label = cwd === "/" ? "/" : cwd.split("/").filter(Boolean).pop() || cwd;
        await addBookmark(session.host_alias, label, cwd);
      }
      const updated = await listBookmarks(session.host_alias);
      setBookmarks(updated);
    } catch (err) {
      setError(String(err));
    }
  };

  const uploadLocalPaths = async (paths: string[]) => {
    for (let idx = 0; idx < paths.length; idx++) {
      const localPath = paths[idx];
      const filename = localPath.split(/[\\/]/).pop() || "upload.bin";
      const remotePath = joinPosix(cwd, filename);
      const remaining = paths.slice(idx);
      const result = await runWithSudoFallback(
        async (elevated) => {
          const bytes = await sftpUploadFile({
            sessionId: session.session_id,
            localPath,
            remotePath,
            useSudo: elevated,
          });
          flashToast(`Uploaded ${filename} (${formatBytes(bytes)})`);
        },
        false,
        `Upload ${filename} into ${cwd} as root`,
        `sudo tee '${remotePath}' < '${filename}'`,
        remaining.length > 1
          ? async () => {
              for (const remPath of remaining) {
                const remName = remPath.split(/[\\/]/).pop() || "upload.bin";
                const bytes = await sftpUploadFile({
                  sessionId: session.session_id,
                  localPath: remPath,
                  remotePath: joinPosix(cwd, remName),
                  useSudo: true,
                });
                flashToast(`Uploaded ${remName} (${formatBytes(bytes)})`);
              }
            }
          : undefined
      );
      if (result === "sudo_prompted" || result === "error") {
        break;
      }
    }
  };

  const uploadLocalPathsRef = useRef(uploadLocalPaths);
  uploadLocalPathsRef.current = uploadLocalPaths;

  // Native Desktop Drag & Drop Upload via Tauri Webview API
  useEffect(() => {
    if (!isTauriRuntime() || !isActiveTab) {
      setIsDragOver(false);
      return;
    }
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (disposed || !isActiveTabRef.current) return;
        if (event.payload.type === "enter" || event.payload.type === "over") {
          setIsDragOver(true);
        } else if (event.payload.type === "leave") {
          setIsDragOver(false);
        } else if (event.payload.type === "drop") {
          setIsDragOver(false);
          if (event.payload.paths.length > 0) {
            void uploadLocalPathsRef.current(event.payload.paths);
          }
        }
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      setIsDragOver(false);
      if (unlisten) unlisten();
    };
  }, [session.session_id, isActiveTab]);

  const handleUploadFiles = async () => {
    if (!isTauriRuntime()) return;
    const picked = await openFileDialog({
      multiple: true,
      title: `Upload file(s) to ${cwd}`,
    });
    if (!picked) return;
    const paths = Array.isArray(picked) ? picked : [picked];
    await uploadLocalPaths(paths);
  };

  const handleUploadFolders = async () => {
    if (!isTauriRuntime()) return;
    const picked = await openFileDialog({
      directory: true,
      multiple: true,
      title: `Upload folder(s) to ${cwd}`,
    });
    if (!picked) return;
    const paths = Array.isArray(picked) ? picked : [picked];
    await uploadLocalPaths(paths);
  };

  const runDeepSearch = async () => {
    const q = deepQuery.trim();
    if (!q) return;
    setDeepSearching(true);
    setError(null);
    try {
      const results = await sshSearchFiles({
        sessionId: session.session_id,
        path: cwd,
        query: q,
        mode: deepMode,
      });
      setDeepResults(results);
    } catch (err) {
      setError(String(err));
    } finally {
      setDeepSearching(false);
    }
  };

  const handleCopyPaths = async (pathsToCopy: string[]) => {
    if (pathsToCopy.length === 0) return;
    try {
      await navigator.clipboard.writeText(pathsToCopy.join("\n"));
      flashToast(
        pathsToCopy.length === 1
          ? `Copied ${pathsToCopy[0]}`
          : `Copied ${pathsToCopy.length} paths to clipboard`
      );
    } catch {
      setError("Clipboard unavailable");
    }
  };

  const handleBatchPin = async (items: RemoteDirEntry[]) => {
    const fileItems = items.filter((it) => !it.is_dir);
    if (fileItems.length === 0) {
      flashToast("Select at least one file to pin to AI Context");
      return;
    }
    try {
      let latestPins = session.pinned_paths;
      for (const item of fileItems) {
        if (!latestPins.includes(item.path)) {
          latestPins = await togglePinPath(session.session_id, item.path);
        }
      }
      updateSessionPinnedPaths(session.session_id, latestPins);
      flashToast(`Pinned ${fileItems.length} file(s) to AI Context`);
    } catch (err) {
      setError(String(err));
    }
  };

  const handleBatchDownload = async (items: RemoteDirEntry[]) => {
    if (!isTauriRuntime() || items.length === 0) return;
    const destDir = await openFileDialog({
      directory: true,
      multiple: false,
      title: `Choose local folder for ${items.length} item(s)`,
    });
    if (!destDir || Array.isArray(destDir)) return;
    let totalBytes = 0;
    const sep = destDir.includes("\\") ? "\\" : "/";
    try {
      for (const item of items) {
        const localPath = `${destDir.replace(/[\\/]$/, "")}${sep}${item.name}`;
        totalBytes += await sftpDownloadFile({
          sessionId: session.session_id,
          remotePath: item.path,
          localPath,
        });
      }
      onRefreshAudit();
      flashToast(
        `Downloaded ${items.length} item(s) (${formatBytes(totalBytes)})`
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const handleDownloadFile = async (entry: RemoteDirEntry) => {
    setCtxMenu(null);
    if (!isTauriRuntime()) return;
    let dest: string | null = null;
    if (entry.is_dir) {
      const destDir = await openFileDialog({
        directory: true,
        multiple: false,
        title: `Choose local folder to save directory ${entry.name}`,
      });
      if (!destDir || Array.isArray(destDir)) return;
      const sep = destDir.includes("\\") ? "\\" : "/";
      dest = `${destDir.replace(/[\\/]$/, "")}${sep}${entry.name}`;
    } else {
      dest = await saveFileDialog({
        defaultPath: entry.name,
        title: `Save ${entry.name} locally`,
      });
    }
    if (!dest) return;
    try {
      const bytes = await sftpDownloadFile({
        sessionId: session.session_id,
        remotePath: entry.path,
        localPath: dest,
      });
      onRefreshAudit();
      flashToast(`Downloaded ${entry.name} (${formatBytes(bytes)})`);
    } catch (err) {
      setError(String(err));
    }
  };

  const openContextMenu = async (
    e: React.MouseEvent,
    entry: RemoteDirEntry | null
  ) => {
    e.preventDefault();
    e.stopPropagation();
    if (entry) {
      if (!selectedPaths.has(entry.path)) {
        selectSingle(entry);
      } else {
        setSelected(entry);
        void updateActiveContext(session.session_id, cwd, entry.path);
      }
    }
    const actions =
      entry && !session.sftp_only
        ? await getContextActions(entry.path, entry.is_dir)
        : [];
    // Clamp menu coordinates to viewport so it never clips off bottom/right edges
    const menuWidth = 292;
    const menuHeight = entry ? 410 : 210;
    const clampedX = Math.max(8, Math.min(e.clientX, window.innerWidth - menuWidth - 8));
    const clampedY = Math.max(8, Math.min(e.clientY, window.innerHeight - menuHeight - 8));
    setCtxMenu({ x: clampedX, y: clampedY, entry, actions });
  };

  const executeCommandAction = async (command: string, useSudo: boolean) => {
    try {
      const res = await sshExecCommand({
        sessionId: session.session_id,
        command,
        cwd,
        useSudo,
      });
      setCmdOutput(
        `$ ${useSudo ? "sudo " : ""}${command} (exit ${res.exit_code}, ${res.duration_ms}ms)\n${res.stdout}${res.stderr}`
      );
      onRefreshAudit();
      void loadDirectory(cwd);
    } catch (err) {
      setCmdOutput(`Error: ${String(err)}`);
    }
  };

  const runContextAction = async (
    action: ContextAction,
    shiftHeld: boolean
  ) => {
    setCtxMenu(null);
    if (shiftHeld) {
      setDialog({
        kind: "edit_command",
        action,
        command: action.command_preview,
      });
      return;
    }
    await executeCommandAction(action.command_preview, action.use_sudo);
  };

  /** Runs a filesystem op; on Permission Denied offers automatic UAC-style `sudo` escalation. */
  const runWithSudoFallback = async (
    op: (useSudo: boolean) => Promise<void>,
    initialSudo: boolean,
    sudoTitle: string,
    sudoCommandPreview: string,
    retryOverride?: () => Promise<void>
  ): Promise<"ok" | "sudo_prompted" | "error"> => {
    setDialogBusy(true);
    setError(null);
    try {
      await op(initialSudo);
      setDialog(null);
      onRefreshAudit();
      await loadDirectory(cwd);
      return "ok";
    } catch (err) {
      if (!session.sftp_only && isPermissionDeniedError(err)) {
        if (!initialSudo) {
          // Try passwordless sudo (`sudo -n` / `doas -n`) or cached sudo first before prompting
          try {
            await op(true);
            setDialog(null);
            onRefreshAudit();
            await loadDirectory(cwd);
            return "ok";
          } catch (sudoErr) {
            if (!isPermissionDeniedError(sudoErr)) {
              setError(String(sudoErr));
              setDialog(null);
              return "error";
            }
          }
        }
        setDialog({
          kind: "sudo_retry",
          title: sudoTitle,
          commandPreview: sudoCommandPreview,
          password: "",
          error: null,
          retry:
            retryOverride ??
            (async () => {
              await op(true);
            }),
        });
        return "sudo_prompted";
      } else {
        setError(String(err));
        setDialog(null);
        return "error";
      }
    } finally {
      setDialogBusy(false);
    }
  };

  const submitDialog = async () => {
    if (!dialog) return;

    if (dialog.kind === "new_file") {
      const trimmed = dialog.name.trim();
      if (!trimmed) return;
      const fullPath = trimmed.startsWith("/")
        ? trimmed
        : joinPosix(cwd, trimmed);
      setDialog(null);
      setEditorState({ path: fullPath, content: "", isNewFile: true });
      return;
    }

    if (dialog.kind === "new_folder") {
      const trimmed = dialog.name.trim();
      if (!trimmed) return;
      const fullPath = trimmed.startsWith("/")
        ? trimmed
        : joinPosix(cwd, trimmed);
      await runWithSudoFallback(
        (elevated) => sftpMkdir(session.session_id, fullPath, elevated),
        dialog.useSudo,
        `Create folder ${fullPath} as root`,
        `sudo mkdir -p '${fullPath}'`
      );
      return;
    }

    if (dialog.kind === "rename") {
      const trimmed = dialog.newName.trim();
      if (!trimmed || trimmed === dialog.entry.name) {
        setDialog(null);
        return;
      }
      const newPath = trimmed.startsWith("/")
        ? trimmed
        : joinPosix(cwd, trimmed);
      await runWithSudoFallback(
        (elevated) =>
          sftpRename(session.session_id, dialog.entry.path, newPath, elevated),
        dialog.useSudo,
        `Rename ${dialog.entry.path} as root`,
        `sudo mv '${dialog.entry.path}' '${newPath}'`
      );
      return;
    }

    if (dialog.kind === "chmod") {
      const mode = dialog.mode.trim();
      if (!mode || dialog.entries.length === 0) return;
      const targets = dialog.entries;
      const preview =
        targets.length === 1
          ? `sudo chmod ${mode} '${targets[0].path}'`
          : `sudo chmod ${mode} (${targets.length} items)`;
      await runWithSudoFallback(
        async (elevated) => {
          for (const item of targets) {
            await sftpChmod(session.session_id, item.path, mode, elevated);
          }
          if (targets.length > 1) {
            flashToast(`Updated permissions (${mode}) on ${targets.length} items`);
          }
        },
        dialog.useSudo,
        targets.length === 1
          ? `Change permissions on ${targets[0].path} as root`
          : `Change permissions on ${targets.length} items as root`,
        preview
      );
      return;
    }

    if (dialog.kind === "delete") {
      const targets = dialog.entries;
      if (targets.length === 0) return;
      const preview =
        targets.length === 1
          ? `sudo rm ${targets[0].is_dir ? "-rf" : "-f"} '${targets[0].path}'`
          : `sudo rm -rf (${targets.length} selected items)`;
      await runWithSudoFallback(
        async (elevated) => {
          for (const item of targets) {
            await sftpRemove(
              session.session_id,
              item.path,
              item.is_dir,
              elevated
            );
          }
          if (targets.length > 1) {
            flashToast(`Deleted ${targets.length} items`);
          }
        },
        dialog.useSudo,
        targets.length === 1
          ? `Delete ${targets[0].path} as root`
          : `Delete ${targets.length} items as root`,
        preview
      );
      return;
    }

    if (dialog.kind === "edit_command") {
      const cmd = dialog.command.trim();
      const useSudo = dialog.action.use_sudo;
      setDialog(null);
      if (cmd) await executeCommandAction(cmd, useSudo);
      return;
    }

    if (dialog.kind === "sudo_retry") {
      if (!dialog.password) return;
      setDialogBusy(true);
      setError(null);
      setDialog({ ...dialog, error: null });
      try {
        const updated = await setSudoPassword(
          session.session_id,
          dialog.password,
          600
        );
        updateSession(updated);
        await dialog.retry();
        setDialog(null);
        onRefreshAudit();
        await loadDirectory(cwd);
      } catch (err) {
        setDialog({
          ...dialog,
          password: "",
          error: String(err),
        });
      } finally {
        setDialogBusy(false);
      }
    }
  };

  const jumpToSymlinkTarget = (entry: RemoteDirEntry) => {
    setCtxMenu(null);
    if (!entry.symlink_target) return;
    const raw = entry.symlink_target;
    const resolved = normalizePosixPath(raw.startsWith("/") ? raw : joinPosix(cwd, raw));
    const parent = resolved.includes("/")
      ? resolved.slice(0, resolved.lastIndexOf("/")) || "/"
      : "/";
    void loadDirectory(entry.is_dir ? resolved : parent);
  };

  const breadcrumbs = cwd.split("/").filter(Boolean);

  return (
    <div
      className="relative flex min-h-0 flex-1 flex-col bg-background"
      onClick={() => setCtxMenu(null)}
    >
      {/* Breadcrumb, Quick Filter & Actions Toolbar */}
      <div className="flex h-9 shrink-0 items-center justify-between gap-2 border-b bg-surface/70 px-3 text-xs">
        <div className="flex min-w-0 flex-1 items-center gap-1">
          <button
            type="button"
            onClick={goBack}
            disabled={!canGoBack}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground disabled:opacity-30 cursor-pointer"
            title="Back (Alt+Left)"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={goForward}
            disabled={!canGoForward}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground disabled:opacity-30 cursor-pointer"
            title="Forward (Alt+Right)"
          >
            <ArrowRight className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={goParent}
            disabled={cwd === "/"}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground disabled:opacity-30 cursor-pointer"
            title="Parent directory (Backspace)"
          >
            <ArrowUp className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={() => void handleToggleBookmark()}
            className={cn(
              "rounded p-1 cursor-pointer",
              isBookmarked
                ? "text-amber-400 hover:bg-surface-elevated"
                : "text-muted hover:bg-surface-elevated hover:text-foreground"
            )}
            title={
              isBookmarked
                ? "Remove folder bookmark"
                : "Bookmark this folder for quick jump"
            }
          >
            <Star
              className={cn("h-3.5 w-3.5", isBookmarked && "fill-amber-400")}
            />
          </button>

          {editingPath ? (
            <input
              ref={pathInputRef}
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
              onBlur={() => setEditingPath(false)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  setEditingPath(false);
                  void loadDirectory(pathInput.trim() || "/");
                } else if (e.key === "Escape") {
                  setEditingPath(false);
                }
              }}
              autoFocus
              className="flex-1 rounded border border-primary bg-background px-2 py-0.5 font-mono text-xs outline-none"
            />
          ) : (
            <div
              onClick={() => setEditingPath(true)}
              className="flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto rounded px-1.5 py-0.5 hover:bg-surface-elevated cursor-text font-mono text-xs"
              title="Click or press Ctrl+L to type a path"
            >
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  void loadDirectory("/");
                }}
                className="rounded px-1 text-muted hover:text-foreground cursor-pointer"
              >
                /
              </button>
              {breadcrumbs.map((seg, i) => {
                const target = `/${breadcrumbs.slice(0, i + 1).join("/")}`;
                return (
                  <span key={target} className="flex items-center">
                    <ChevronRight className="h-3 w-3 text-muted/60" />
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void loadDirectory(target);
                      }}
                      className="rounded px-1 hover:bg-surface-elevated hover:text-foreground cursor-pointer"
                    >
                      {seg}
                    </button>
                  </span>
                );
              })}
            </div>
          )}
        </div>

        {/* Quick Folder Filter (`/`) */}
        <div className="relative hidden md:flex items-center">
          <Search className="pointer-events-none absolute left-2 h-3 w-3 text-muted" />
          <input
            ref={filterInputRef}
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Filter ( / )"
            className="w-32 focus:w-44 transition-all rounded border bg-background pl-6 pr-5 py-0.5 font-mono text-[11px] outline-none focus:border-primary"
          />
          {filterText && (
            <button
              type="button"
              onClick={() => setFilterText("")}
              className="absolute right-1 text-muted hover:text-foreground cursor-pointer"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {session.sftp_only && (
            <span className="mr-1 rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-400">
              SFTP-only
            </span>
          )}
          <button
            type="button"
            onClick={() => setShowHidden((v) => !v)}
            className={cn(
              "rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer transition-colors",
              showHidden
                ? "border-border bg-surface-elevated text-foreground"
                : "border-transparent text-muted hover:text-foreground"
            )}
            title="Toggle hidden dotfiles (Ctrl+H)"
          >
            .*
          </button>
          <button
            type="button"
            onClick={() => setShowDeepSearch((v) => !v)}
            className={cn(
              "rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer transition-colors",
              showDeepSearch
                ? "border-primary bg-primary/15 text-primary"
                : "border-transparent text-muted hover:text-foreground"
            )}
            title="Recursive server-side search (find / grep)"
          >
            Find
          </button>
          <div
            className="flex items-center rounded border border-border/70 bg-background/70 p-0.5"
            role="group"
            aria-label="Folder view mode"
          >
            <button
              type="button"
              onClick={() => setViewMode("details")}
              className={cn(
                "rounded p-1 cursor-pointer transition-colors",
                viewMode === "details"
                  ? "bg-surface-elevated text-foreground"
                  : "text-muted hover:text-foreground"
              )}
              title="Details view"
            >
              <List className="h-3 w-3" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode("compact")}
              className={cn(
                "rounded p-1 cursor-pointer transition-colors",
                viewMode === "compact"
                  ? "bg-surface-elevated text-foreground"
                  : "text-muted hover:text-foreground"
              )}
              title="Compact list view"
            >
              <AlignJustify className="h-3 w-3" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode("grid")}
              className={cn(
                "rounded p-1 cursor-pointer transition-colors",
                viewMode === "grid"
                  ? "bg-surface-elevated text-foreground"
                  : "text-muted hover:text-foreground"
              )}
              title="Grid icons view"
            >
              <LayoutGrid className="h-3 w-3" />
            </button>
          </div>
          <button
            type="button"
            onClick={toggleAiLens}
            className={cn(
              "flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium cursor-pointer transition-colors",
              aiLensEnabled
                ? "border-ai/40 bg-ai/10 text-ai"
                : "border-border bg-background text-muted hover:text-foreground"
            )}
            title="Show or hide the AI Permissions column in the file table (Ctrl+Shift+L · visual indicator only, does not block MCP)"
          >
            {aiLensEnabled ? (
              <Eye className="h-3 w-3" />
            ) : (
              <EyeOff className="h-3 w-3" />
            )}
            <span className="hidden md:inline">AI Col</span>
          </button>
          <button
            type="button"
            onClick={() => void handleUploadFiles()}
            className="flex items-center gap-1 rounded px-2 py-1 text-xs text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            title="Upload local file(s) to this folder"
          >
            <Upload className="h-3.5 w-3.5 text-primary" />
            <span className="hidden xl:inline">Upload</span>
          </button>
          <button
            type="button"
            onClick={() => void handleUploadFolders()}
            className="flex items-center gap-1 rounded px-2 py-1 text-xs text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            title="Upload local folder(s) recursively"
          >
            <FolderPlus className="h-3.5 w-3.5 text-primary" />
            <span className="hidden xl:inline">Upload Dir</span>
          </button>
          <button
            type="button"
            onClick={() => setDialog({ kind: "new_file", name: "" })}
            className="flex items-center gap-1 rounded px-2 py-1 text-xs text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            title="Create new remote file & open editor"
          >
            <FilePlus className="h-3.5 w-3.5 text-emerald-400" />
            <span className="hidden lg:inline">New File</span>
          </button>
          <button
            type="button"
            onClick={() =>
              setDialog({ kind: "new_folder", name: "", useSudo: false })
            }
            className="flex items-center gap-1 rounded px-2 py-1 text-xs text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            title="Create new remote folder"
          >
            <FolderPlus className="h-3.5 w-3.5 text-sky-400" />
            <span className="hidden lg:inline">New Folder</span>
          </button>
          <button
            type="button"
            onClick={() => void loadDirectory(cwd)}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
            title="Refresh"
          >
            <RefreshCw
              className={cn("h-3.5 w-3.5", loading && "animate-spin")}
            />
          </button>
        </div>
      </div>

      {/* AI Context Pinned Files Micro-Bar */}
      {session.pinned_paths.length > 0 && (
        <div className="flex shrink-0 items-center gap-1.5 overflow-x-auto border-b bg-primary/[0.04] px-3 py-1 text-[11px]">
          <span className="flex items-center gap-1 font-medium text-primary shrink-0">
            <Pin className="h-3 w-3" /> AI Context:
          </span>
          {session.pinned_paths.map((p) => (
            <span
              key={p}
              className="inline-flex items-center gap-1 rounded border border-primary/30 bg-surface px-1.5 py-0.5 font-mono text-[10px]"
            >
              <span>{p}</span>
              <button
                type="button"
                onClick={() => void handleTogglePin(p)}
                className="text-muted hover:text-foreground cursor-pointer"
              >
                <X className="h-2.5 w-2.5" />
              </button>
            </span>
          ))}
        </div>
      )}

      {/* Recursive Server-Side Search Strip */}
      {showDeepSearch && !session.sftp_only && (
        <div className="border-b bg-surface-elevated/40 px-4 py-2 text-xs space-y-2">
          <div className="flex items-center gap-2">
            <select
              value={deepMode}
              onChange={(e) => setDeepMode(e.target.value as "name" | "content")}
              className="rounded border bg-background px-2 py-1 font-mono text-[11px] outline-none"
            >
              <option value="name">Filename (find)</option>
              <option value="content">Content (grep)</option>
            </select>
            <input
              value={deepQuery}
              onChange={(e) => setDeepQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void runDeepSearch();
              }}
              placeholder={`Search recursively under ${cwd}...`}
              className="flex-1 rounded border bg-background px-2.5 py-1 font-mono text-xs outline-none focus:border-primary"
            />
            <button
              type="button"
              disabled={deepSearching || !deepQuery.trim()}
              onClick={() => void runDeepSearch()}
              className="rounded bg-primary px-3 py-1 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              {deepSearching ? "Searching..." : "Search"}
            </button>
            <button
              type="button"
              onClick={() => setShowDeepSearch(false)}
              className="rounded p-1 text-muted hover:text-foreground cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          {deepResults.length > 0 && (
            <div className="max-h-36 overflow-auto rounded border bg-background p-1.5 font-mono text-[11px] space-y-0.5">
              {deepResults.map((line, i) => {
                const filePath =
                  deepMode === "name" ? line.trim() : line.split(":")[0] || "";
                const normPath = normalizePosixPath(filePath);
                const parentDir = normPath.includes("/")
                  ? normPath.slice(0, normPath.lastIndexOf("/")) || "/"
                  : "/";
                return (
                  <div
                    key={i}
                    className="group flex items-center justify-between gap-2 rounded px-1.5 py-0.5 hover:bg-surface-elevated"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        void loadDirectory(parentDir, { focusPath: normPath });
                      }}
                      onDoubleClick={() => {
                        if (deepMode === "content") {
                          void openEditorByPath(normPath);
                        }
                      }}
                      className="min-w-0 flex-1 truncate text-left cursor-pointer"
                      title={`Click to locate ${normPath} in ${parentDir}`}
                    >
                      {line}
                    </button>
                    {deepMode === "content" && (
                      <button
                        type="button"
                        onClick={() => void openEditorByPath(normPath)}
                        className="hidden group-hover:inline-flex shrink-0 rounded border px-1.5 py-0.5 text-[10px] text-emerald-400 hover:bg-emerald-500/15 cursor-pointer"
                      >
                        Edit
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Active Transfer Progress Bar */}
      {activeTransfer && !activeTransfer.done && (
        <div className="flex shrink-0 items-center justify-between gap-3 border-b bg-primary/10 px-4 py-1 text-[11px] font-mono">
          <div className="flex min-w-0 flex-1 items-center gap-3">
            <span className="truncate text-primary">
              {activeTransfer.direction === "upload" ? "Uploading" : "Downloading"}{" "}
              {activeTransfer.filename}...
            </span>
            {activeTransfer.total > 0 && (
              <div className="h-1.5 w-28 overflow-hidden rounded-full bg-background">
                <div
                  style={{
                    width: `${Math.min(
                      100,
                      Math.round((activeTransfer.transferred / activeTransfer.total) * 100)
                    )}%`,
                  }}
                  className="h-full bg-primary transition-all"
                />
              </div>
            )}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span className="tabular-nums text-muted">
              {formatBytes(activeTransfer.transferred)} /{" "}
              {formatBytes(activeTransfer.total)}
            </span>
            <button
              type="button"
              onClick={() => void cancelTransfer(activeTransfer.id)}
              className="rounded border border-rose-500/40 px-1.5 py-0.5 text-[10px] text-rose-400 hover:bg-rose-500/15 cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {infoToast && (
        <div className="border-b bg-emerald-500/10 px-4 py-1 font-mono text-[11px] text-emerald-400">
          {infoToast}
        </div>
      )}

      {error && (
        <div className="flex items-center justify-between border-b bg-rose-500/10 px-4 py-1.5 font-mono text-xs text-rose-400">
          <span className="truncate">{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="ml-2 rounded p-0.5 hover:bg-rose-500/20 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Multi-Select Batch Action Bar */}
      {selectedEntries.length > 1 && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b bg-primary/10 px-4 py-1.5 text-xs">
          <div className="flex items-center gap-2 font-medium text-primary">
            <span className="rounded bg-primary/20 px-1.5 py-0.5 font-mono text-[11px] tabular-nums">
              {selectedEntries.length} selected
            </span>
            <span className="hidden sm:inline text-[11px] text-muted">
              Ctrl/Shift+Click · Ctrl+A · Esc to clear
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => void handleBatchPin(selectedEntries)}
              className="flex items-center gap-1 rounded border border-primary/40 bg-surface px-2 py-1 text-[11px] text-primary hover:bg-primary/15 cursor-pointer"
            >
              <Pin className="h-3 w-3" /> Pin to AI
            </button>
            <button
              type="button"
              onClick={() => void handleBatchDownload(selectedEntries)}
              className="flex items-center gap-1 rounded border bg-surface px-2 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
            >
              <Download className="h-3 w-3 text-primary" /> Download
            </button>
            <button
              type="button"
              onClick={() =>
                setDialog({
                  kind: "chmod",
                  entries: selectedEntries,
                  mode: selectedEntries[0]?.mode_octal || "0644",
                  useSudo: false,
                })
              }
              className="flex items-center gap-1 rounded border bg-surface px-2 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
            >
              <Shield className="h-3 w-3 text-amber-400" /> Chmod
            </button>
            <button
              type="button"
              onClick={() =>
                void handleCopyPaths(selectedEntries.map((e) => e.path))
              }
              className="flex items-center gap-1 rounded border bg-surface px-2 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
            >
              <Copy className="h-3 w-3 text-muted" /> Copy Paths
            </button>
            <button
              type="button"
              onClick={() =>
                setDialog({
                  kind: "delete",
                  entries: selectedEntries,
                  useSudo: false,
                })
              }
              className="flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/25 cursor-pointer"
            >
              <Trash2 className="h-3 w-3" /> Delete
            </button>
            <button
              type="button"
              onClick={() => {
                setSelectedPaths(new Set());
                setSelected(null);
                setAnchorPath(null);
              }}
              className="rounded p-1 text-muted hover:text-foreground cursor-pointer"
              title="Clear selection (Esc)"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Split Explorer + Optional Quick Look Side Panel */}
      <div className="relative flex min-h-0 flex-1">
        {isDragOver && (
          <div className="pointer-events-none absolute inset-2 z-30 flex flex-col items-center justify-center rounded-lg border-2 border-dashed border-primary bg-primary/15 backdrop-blur-[2px]">
            <Upload className="h-8 w-8 text-primary mb-2" />
            <div className="text-sm font-semibold text-foreground">
              Drop file(s) or folder(s) to upload to{" "}
              <code className="font-mono text-primary">{cwd}</code>
            </div>
            <div className="text-[11px] text-muted mt-1">
              Supports recursive folder upload &amp; automatic sudo escalation
            </div>
          </div>
        )}
        <div
          className="flex min-w-0 flex-1 flex-col"
          onContextMenu={(e) => void openContextMenu(e, null)}
        >
          {/* Sortable Column Header (or compact Sort Strip in Grid mode) */}
          {viewMode === "grid" ? (
            <div className="flex items-center justify-between border-b bg-surface px-4 py-1.5 text-[11px] text-muted">
              <div className="flex items-center gap-2">
                <span className="font-medium">Sort:</span>
                {(
                  [
                    ["name", "Name"],
                    ["mode", "Mode"],
                    ["size", "Size"],
                    ["mtime", "Modified"],
                  ] as [SortField, string][]
                ).map(([field, label]) => (
                  <button
                    key={field}
                    type="button"
                    onClick={() => toggleSort(field)}
                    className={cn(
                      "inline-flex items-center gap-1 rounded px-1.5 py-0.5 cursor-pointer transition-colors",
                      sortBy === field
                        ? "bg-surface-elevated font-medium text-foreground"
                        : "hover:text-foreground"
                    )}
                  >
                    <span>{label}</span>
                    {sortBy === field &&
                      (sortDir === "asc" ? (
                        <ArrowUp className="h-3 w-3" />
                      ) : (
                        <ArrowDown className="h-3 w-3" />
                      ))}
                  </button>
                ))}
              </div>
              <span className="font-mono text-[10px]">
                {filterText || !showHidden
                  ? `${visibleEntries.length}/${entries.length} items`
                  : `${entries.length} items`}
              </span>
            </div>
          ) : (
            <div
              className={cn(
                "grid items-center border-b bg-surface px-4 text-[11px] font-medium text-muted",
                viewMode === "compact" ? "py-1" : "py-1.5",
                aiLensEnabled
                  ? "grid-cols-[1fr_72px_88px_112px_168px]"
                  : "grid-cols-[1fr_72px_88px_112px]"
              )}
            >
              <button
                type="button"
                onClick={() => toggleSort("name")}
                className="flex items-center gap-1 text-left hover:text-foreground cursor-pointer"
              >
                <span>
                  Name{" "}
                  {(filterText || !showHidden) && (
                    <span className="font-mono text-[10px] text-primary">
                      ({visibleEntries.length}/{entries.length})
                    </span>
                  )}
                </span>
                {sortBy === "name" &&
                  (sortDir === "asc" ? (
                    <ArrowUp className="h-3 w-3" />
                  ) : (
                    <ArrowDown className="h-3 w-3" />
                  ))}
              </button>
              <button
                type="button"
                onClick={() => toggleSort("mode")}
                className="flex items-center gap-1 text-left hover:text-foreground cursor-pointer"
              >
                <span>Mode</span>
                {sortBy === "mode" &&
                  (sortDir === "asc" ? (
                    <ArrowUp className="h-3 w-3" />
                  ) : (
                    <ArrowDown className="h-3 w-3" />
                  ))}
              </button>
              <button
                type="button"
                onClick={() => toggleSort("size")}
                className="flex items-center justify-end gap-1 pr-3 hover:text-foreground cursor-pointer"
              >
                {sortBy === "size" &&
                  (sortDir === "asc" ? (
                    <ArrowUp className="h-3 w-3" />
                  ) : (
                    <ArrowDown className="h-3 w-3" />
                  ))}
                <span>Size</span>
              </button>
              <button
                type="button"
                onClick={() => toggleSort("mtime")}
                className="flex items-center gap-1 text-left hover:text-foreground cursor-pointer"
              >
                <span>Modified</span>
                {sortBy === "mtime" &&
                  (sortDir === "asc" ? (
                    <ArrowUp className="h-3 w-3" />
                  ) : (
                    <ArrowDown className="h-3 w-3" />
                  ))}
              </button>
              {aiLensEnabled && (
                <span className="text-ai">AI Permissions (MCP)</span>
              )}
            </div>
          )}

          {/* Virtualized 60fps File List with Windows-style rubber-band marquee selection */}
          <div
            ref={listParentRef}
            onScroll={() => {
              if (ctxMenu) setCtxMenu(null);
            }}
            onMouseDown={handleListMouseDown}
            onClick={() => {
              if (suppressNextClickRef.current) {
                suppressNextClickRef.current = false;
                return;
              }
              setSelectedPaths(new Set());
              setSelected(null);
              setAnchorPath(null);
            }}
            className="relative flex-1 overflow-y-auto select-none cursor-default"
          >
            {!loading && visibleEntries.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center p-8 text-center text-xs text-muted">
                {entries.length === 0 ? (
                  <>
                    <FolderOpen className="mb-2 h-8 w-8 text-muted/50" />
                    <div className="font-medium text-foreground">
                      This folder is empty
                    </div>
                    <p className="mt-1 text-[11px] text-muted">
                      Drag and drop files/folders here or create one below.
                    </p>
                    <div className="mt-3 flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setDialog({ kind: "new_file", name: "" })}
                        className="flex items-center gap-1 rounded border bg-surface px-2.5 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                      >
                        <FilePlus className="h-3 w-3 text-emerald-400" />
                        New File
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setDialog({
                            kind: "new_folder",
                            name: "",
                            useSudo: false,
                          })
                        }
                        className="flex items-center gap-1 rounded border bg-surface px-2.5 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                      >
                        <FolderPlus className="h-3 w-3 text-sky-400" />
                        New Folder
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleUploadFiles()}
                        className="flex items-center gap-1 rounded border bg-surface px-2.5 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                      >
                        <Upload className="h-3 w-3 text-primary" />
                        Upload
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <Search className="mb-2 h-7 w-7 text-muted/50" />
                    <div className="font-medium text-foreground">
                      No matching items in {cwd}
                    </div>
                    <p className="mt-1 text-[11px] text-muted">
                      {entries.length} item(s) hidden by current filter or dotfile toggle.
                    </p>
                    <div className="mt-3 flex items-center gap-2">
                      {filterText && (
                        <button
                          type="button"
                          onClick={() => setFilterText("")}
                          className="rounded border bg-surface px-2.5 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                        >
                          Clear Filter
                        </button>
                      )}
                      {!showHidden && (
                        <button
                          type="button"
                          onClick={() => setShowHidden(true)}
                          className="rounded border bg-surface px-2.5 py-1 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                        >
                          Show Dotfiles (.*)
                        </button>
                      )}
                    </div>
                  </>
                )}
              </div>
            ) : (
              <div
                style={{
                  height: `${
                    viewMode === "grid"
                      ? rowVirtualizer.getTotalSize() + 16
                      : rowVirtualizer.getTotalSize()
                  }px`,
                  width: "100%",
                  position: "relative",
                }}
              >
                {viewMode === "grid"
                  ? rowVirtualizer.getVirtualItems().map((vRow) => {
                      const startIdx = vRow.index * gridCols;
                      const rowEntries = visibleEntries.slice(
                        startIdx,
                        startIdx + gridCols
                      );
                      return (
                        <div
                          key={`grid-row-${vRow.index}`}
                          style={{
                            position: "absolute",
                            top: 8,
                            left: 0,
                            width: "100%",
                            height: `${vRow.size}px`,
                            transform: `translateY(${vRow.start}px)`,
                            gridTemplateColumns: `repeat(${gridCols}, minmax(0, 1fr))`,
                          }}
                          className="grid gap-2 px-3 py-1"
                        >
                          {rowEntries.map((entry) => {
                            const verdict = verdicts[entry.path] ?? "out_of_scope";
                            const isSelected = selectedPaths.has(entry.path);
                            const isFocused = selected?.path === entry.path;
                            const isPinned = session.pinned_paths.includes(entry.path);
                            const isAiTouching =
                              aiActivity?.session_id === session.session_id &&
                              aiActivity.target === entry.path;
                            const dimmed =
                              aiLensEnabled &&
                              (verdict === "secret_blocked" ||
                                verdict === "out_of_scope");

                            return (
                              <div
                                key={entry.path}
                                onClick={(e) => handleRowClick(e, entry)}
                                onDoubleClick={() => {
                                  if (entry.is_dir) {
                                    void loadDirectory(entry.path);
                                  } else {
                                    void openEditor(entry);
                                  }
                                }}
                                onContextMenu={(e) => void openContextMenu(e, entry)}
                                title={`${entry.name}\n${entry.mode_rwx} (${entry.mode_octal})${
                                  entry.is_dir
                                    ? folderSizes[entry.path] !== undefined
                                      ? ` · ${formatBytes(folderSizes[entry.path])}`
                                      : ""
                                    : ` · ${formatBytes(entry.size)}`
                                }`}
                                className={cn(
                                  "relative flex flex-col items-center justify-center rounded-md border px-2 py-1.5 text-center transition-colors cursor-default overflow-hidden",
                                  isSelected
                                    ? "border-primary/70 bg-primary/20 text-foreground"
                                    : "border-border/50 bg-surface/40 hover:bg-surface-elevated/70",
                                  isFocused && "ring-1 ring-inset ring-primary/60",
                                  dimmed && !isSelected && "opacity-80",
                                  aiLensEnabled &&
                                    verdict === "read_write" &&
                                    !isSelected &&
                                    "border-primary/50 bg-primary/[0.05]",
                                  aiLensEnabled &&
                                    verdict === "read_only" &&
                                    !isSelected &&
                                    "border-amber-400/50",
                                  aiLensEnabled &&
                                    verdict === "secret_blocked" &&
                                    !isSelected &&
                                    "border-rose-500/60 bg-rose-500/[0.06]",
                                  isAiTouching &&
                                    "ring-1 ring-inset ring-emerald-400/70 bg-emerald-500/10"
                                )}
                              >
                                {aiLensEnabled && (
                                  <span
                                    className={cn(
                                      "absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full",
                                      verdict === "read_write" && "bg-primary",
                                      verdict === "read_only" && "bg-amber-400",
                                      verdict === "secret_blocked" && "bg-rose-500",
                                      verdict === "out_of_scope" && "bg-muted/50"
                                    )}
                                    title={verdict}
                                  />
                                )}
                                {isPinned && (
                                  <Pin className="absolute left-1.5 top-1.5 h-2.5 w-2.5 text-primary" />
                                )}
                                <div className="relative mb-1">
                                  {renderEntryIcon(entry, verdict, "h-7 w-7")}
                                  {entry.is_symlink && (
                                    <Link2
                                      className={cn(
                                        "absolute -bottom-0.5 -right-1 h-3 w-3 rounded bg-background p-0.5",
                                        entry.is_broken_symlink
                                          ? "text-rose-400"
                                          : "text-sky-400"
                                      )}
                                    />
                                  )}
                                </div>
                                <span className="w-full truncate font-mono text-[11px] leading-tight">
                                  {entry.name}
                                </span>
                                <span className="mt-0.5 w-full truncate font-mono text-[9px] text-muted tabular-nums">
                                  {entry.is_dir
                                    ? folderSizes[entry.path] !== undefined
                                      ? `${formatBytes(folderSizes[entry.path])} · ${entry.mode_octal}`
                                      : entry.mode_octal
                                    : `${formatBytes(entry.size)} · ${entry.mode_octal}`}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      );
                    })
                  : rowVirtualizer.getVirtualItems().map((vRow) => {
                      const entry = visibleEntries[vRow.index];
                      const verdict = verdicts[entry.path] ?? "out_of_scope";
                      const isSelected = selectedPaths.has(entry.path);
                      const isFocused = selected?.path === entry.path;
                      const isPinned = session.pinned_paths.includes(entry.path);
                      const isAiTouching =
                        aiActivity?.session_id === session.session_id &&
                        aiActivity.target === entry.path;
                      const dimmed =
                        aiLensEnabled &&
                        (verdict === "secret_blocked" || verdict === "out_of_scope");

                      return (
                        <div
                          key={entry.path}
                          style={{
                            position: "absolute",
                            top: 0,
                            left: 0,
                            width: "100%",
                            height: `${vRow.size}px`,
                            transform: `translateY(${vRow.start}px)`,
                          }}
                          onClick={(e) => handleRowClick(e, entry)}
                          onDoubleClick={() => {
                            if (entry.is_dir) {
                              void loadDirectory(entry.path);
                            } else {
                              void openEditor(entry);
                            }
                          }}
                          onContextMenu={(e) => void openContextMenu(e, entry)}
                          className={cn(
                            "grid items-center border-b border-border/40 px-4 cursor-default transition-colors",
                            viewMode === "compact" ? "text-[11px]" : "text-xs",
                            aiLensEnabled
                              ? "grid-cols-[1fr_72px_88px_112px_168px]"
                              : "grid-cols-[1fr_72px_88px_112px]",
                            isSelected
                              ? "bg-primary/20 text-foreground"
                              : "hover:bg-surface-elevated/60",
                            isFocused && "ring-1 ring-inset ring-primary/50",
                            dimmed && !isSelected && "opacity-80",
                            aiLensEnabled &&
                              verdict === "read_write" &&
                              !isSelected &&
                              "border-l-2 border-l-primary bg-primary/[0.04]",
                            aiLensEnabled &&
                              verdict === "read_only" &&
                              "border-l-2 border-l-amber-400/70",
                            aiLensEnabled &&
                              verdict === "secret_blocked" &&
                              !isSelected &&
                              "border-l-2 border-l-rose-500 bg-rose-500/[0.05]",
                            isAiTouching &&
                              "ring-1 ring-inset ring-emerald-400/70 bg-emerald-500/10"
                          )}
                        >
                          <div className="flex items-center gap-2 min-w-0 pr-2">
                            {renderEntryIcon(
                              entry,
                              verdict,
                              viewMode === "compact" ? "h-3 w-3" : "h-3.5 w-3.5"
                            )}

                            <span className="truncate font-mono">{entry.name}</span>

                            {entry.is_symlink && (
                              <span
                                className={cn(
                                  "inline-flex items-center gap-0.5 rounded bg-surface-elevated px-1 text-[10px] font-mono shrink-0",
                                  entry.is_broken_symlink
                                    ? "text-rose-400"
                                    : "text-sky-400"
                                )}
                                title={`Symlink -> ${entry.symlink_target ?? "?"}${
                                  entry.is_broken_symlink ? " (broken)" : ""
                                }`}
                              >
                                <Link2 className="h-2.5 w-2.5" />
                                {entry.symlink_target
                                  ? `-> ${entry.symlink_target}`
                                  : "link"}
                                {entry.is_broken_symlink ? " (broken)" : ""}
                              </span>
                            )}

                            {isPinned && (
                              <Pin className="h-3 w-3 shrink-0 text-primary" />
                            )}
                          </div>

                          <span
                            className="font-mono text-[11px] text-muted tabular-nums"
                            title={entry.mode_rwx}
                          >
                            {entry.mode_octal}
                          </span>
                          <span
                            className="font-mono text-[11px] text-muted tabular-nums text-right pr-3"
                            title={
                              entry.is_dir
                                ? folderSizes[entry.path] !== undefined
                                  ? `${folderSizes[entry.path].toLocaleString()} B`
                                  : undefined
                                : `${entry.size.toLocaleString()} B`
                            }
                          >
                            {!entry.is_dir ? (
                              formatBytes(entry.size)
                            ) : folderSizes[entry.path] !== undefined ? (
                              formatBytes(folderSizes[entry.path])
                            ) : loadingSingleFolders[entry.path] ||
                              (loadingFolderSizes && !entry.is_symlink) ? (
                              <span className="opacity-60">…</span>
                            ) : !session.sftp_only && !entry.is_symlink ? (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void measureSingleFolder(entry);
                                }}
                                title="Click to calculate folder size"
                                className="hover:text-foreground cursor-pointer"
                              >
                                —
                              </button>
                            ) : (
                              "—"
                            )}
                          </span>
                          <span className="font-mono text-[11px] text-muted tabular-nums truncate">
                            {formatMtime(entry.mtime)}
                          </span>
                          {aiLensEnabled && (
                            <div>
                              <VerdictBadge verdict={verdict} compact={viewMode === "compact"} />
                            </div>
                          )}
                        </div>
                      );
                    })}

                {/* Translucent Windows-style drag marquee box */}
                {marquee?.active && (
                  <div
                    style={{
                      position: "absolute",
                      left: `${Math.min(marquee.startX, marquee.curX)}px`,
                      top: `${Math.min(marquee.startY, marquee.curY)}px`,
                      width: `${Math.abs(marquee.curX - marquee.startX)}px`,
                      height: `${Math.abs(marquee.curY - marquee.startY)}px`,
                    }}
                    className="pointer-events-none z-20 rounded-[2px] border border-primary/80 bg-primary/15"
                  />
                )}
              </div>
            )}
          </div>
        </div>

        {/* Quick Look (`Space`) & Live Log Tailer Side Panel */}
        {quickLook && (
          <div className="flex w-[42%] shrink-0 flex-col border-l bg-surface">
            <div className="flex items-center justify-between border-b px-3 py-2 text-xs">
              <div className="flex items-center gap-1.5 min-w-0">
                <span className="font-mono font-medium truncate">
                  {quickLook.entry.name}
                </span>
                {quickLook.truncated && (
                  <span className="shrink-0 rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] text-amber-400">
                    {quickLook.following ? "Tail" : "Preview"} ·{" "}
                    {formatBytes(quickLook.totalBytes)}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    setQuickLook((q) =>
                      q ? { ...q, following: !q.following } : null
                    )
                  }
                  className={cn(
                    "rounded border px-1.5 py-0.5 text-[10px] font-mono cursor-pointer",
                    quickLook.following
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-400"
                      : "border-border text-muted"
                  )}
                >
                  {quickLook.following ? "● Follow" : "Follow"}
                </button>
                <button
                  type="button"
                  onClick={() => void handleTogglePin(quickLook.entry.path)}
                  className="rounded border px-1.5 py-0.5 text-[10px] text-primary hover:bg-primary/10 cursor-pointer"
                >
                  Pin to AI
                </button>
                <button
                  type="button"
                  onClick={() => setQuickLook(null)}
                  className="rounded p-0.5 text-muted hover:text-foreground cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <div className="border-b px-3 py-1.5">
              <input
                value={quickLook.filter}
                onChange={(e) =>
                  setQuickLook((q) =>
                    q ? { ...q, filter: e.target.value } : null
                  )
                }
                placeholder="Filter lines (e.g. error, warn, 502)..."
                className="w-full rounded border bg-background px-2 py-1 font-mono text-[11px] outline-none focus:border-primary"
              />
            </div>

            <div className="flex-1 overflow-auto bg-background p-3 font-mono text-[11px] leading-relaxed select-text">
              {quickLook.content
                .split("\n")
                .filter(
                  (line) =>
                    !quickLook.filter ||
                    line
                      .toLowerCase()
                      .includes(quickLook.filter.toLowerCase())
                )
                .map((line, i) => {
                  const lower = line.toLowerCase();
                  return (
                    <div
                      key={i}
                      className={cn(
                        "whitespace-pre-wrap break-all",
                        lower.includes("error") && "text-rose-400",
                        !lower.includes("error") &&
                          lower.includes("warn") &&
                          "text-amber-400"
                      )}
                    >
                      {line || "\u00A0"}
                    </div>
                  );
                })}
            </div>
          </div>
        )}
      </div>

      {/* Inline Command Output Strip */}
      {cmdOutput && (
        <div className="relative max-h-32 overflow-auto border-t bg-surface-elevated/70 px-4 py-2 font-mono text-[11px] select-text">
          <button
            type="button"
            onClick={() => setCmdOutput(null)}
            className="absolute right-2 top-1.5 rounded p-0.5 text-muted hover:text-foreground cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
          <pre className="whitespace-pre-wrap">{cmdOutput}</pre>
        </div>
      )}

      {/* Viewport-Clamped Transparent POSIX Context Menu */}
      {ctxMenu && (
        <div
          style={{ left: ctxMenu.x, top: ctxMenu.y }}
          onClick={(e) => e.stopPropagation()}
          onContextMenu={(e) => {
            e.preventDefault();
            e.stopPropagation();
          }}
          className="fixed z-50 w-72 rounded-md border bg-surface p-1 shadow-2xl text-xs"
        >
          {ctxMenu.entry ? (
            <>
              {!ctxMenu.entry.is_dir ? (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      const entry = ctxMenu.entry!;
                      setCtxMenu(null);
                      void openEditor(entry);
                    }}
                    className="flex w-full items-center justify-between rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
                  >
                    <span className="flex items-center gap-1.5">
                      <Edit3 className="h-3.5 w-3.5 text-emerald-400" />
                      Edit (CodeMirror + Diff)
                    </span>
                    <span className="font-mono text-[10px] text-muted">
                      Enter
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const entry = ctxMenu.entry!;
                      setCtxMenu(null);
                      void openQuickLook(entry);
                    }}
                    className="flex w-full items-center justify-between rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
                  >
                    <span className="flex items-center gap-1.5">
                      <Eye className="h-3.5 w-3.5 text-sky-400" />
                      Quick Look / Live Tail
                    </span>
                    <span className="font-mono text-[10px] text-muted">
                      Space
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDownloadFile(ctxMenu.entry!)}
                    className="flex w-full items-center gap-1.5 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5 text-primary" />
                    Download to Local PC
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      const entry = ctxMenu.entry!;
                      setCtxMenu(null);
                      void loadDirectory(entry.path);
                    }}
                    className="flex w-full items-center justify-between rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
                  >
                    <span className="flex items-center gap-1.5">
                      <FolderOpen className="h-3.5 w-3.5 text-sky-400" />
                      Open Folder
                    </span>
                    <span className="font-mono text-[10px] text-muted">
                      Enter
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDownloadFile(ctxMenu.entry!)}
                    className="flex w-full items-center gap-1.5 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5 text-primary" />
                    Download Folder Recursively
                  </button>
                </>
              )}

              {ctxMenu.entry.is_symlink && ctxMenu.entry.symlink_target && (
                <button
                  type="button"
                  onClick={() => jumpToSymlinkTarget(ctxMenu.entry!)}
                  className="flex w-full items-center gap-1.5 rounded px-2 py-1.5 text-sky-400 hover:bg-surface-elevated cursor-pointer"
                >
                  <ArrowRight className="h-3.5 w-3.5" />
                  Go to symlink target
                </button>
              )}

              <button
                type="button"
                onClick={() => {
                  const path = ctxMenu.entry!.path;
                  setCtxMenu(null);
                  void handleTogglePin(path);
                }}
                className="flex w-full items-center justify-between rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <span className="flex items-center gap-1.5">
                  <Pin className="h-3.5 w-3.5 text-primary" />
                  Pin / Unpin to AI Context
                </span>
                <span className="font-mono text-[10px] text-muted">P</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  const path = ctxMenu.entry!.path;
                  setCtxMenu(null);
                  void handleCopyPaths([path]);
                }}
                className="flex w-full items-center gap-1.5 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5 text-muted" />
                Copy Remote Path
              </button>

              <button
                type="button"
                onClick={() => {
                  const entry = ctxMenu.entry!;
                  setCtxMenu(null);
                  setDialog({
                    kind: "rename",
                    entry,
                    newName: entry.name,
                    useSudo: false,
                  });
                }}
                className="flex w-full items-center justify-between rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <span className="flex items-center gap-1.5">
                  <Edit3 className="h-3.5 w-3.5 text-muted" />
                  Rename / Move
                </span>
                <span className="font-mono text-[10px] text-muted">F2</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  const entry = ctxMenu.entry!;
                  const targets =
                    selectedPaths.has(entry.path) && selectedEntries.length > 1
                      ? selectedEntries
                      : [entry];
                  setCtxMenu(null);
                  setDialog({
                    kind: "chmod",
                    entries: targets,
                    mode: entry.mode_octal,
                    useSudo: false,
                  });
                }}
                className="flex w-full items-center justify-between rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <span className="flex items-center gap-1.5">
                  <Shield className="h-3.5 w-3.5 text-amber-400" />
                  Permissions (chmod)
                </span>
                <span className="font-mono text-[10px] text-muted">
                  {ctxMenu.entry.mode_octal}
                </span>
              </button>

              {ctxMenu.actions.length > 0 && (
                <>
                  <div className="my-1 border-t" />
                  <div className="px-2 py-0.5 text-[10px] text-muted flex items-center gap-1">
                    <Terminal className="h-3 w-3" />
                    Transparent Commands (Shift+Click to edit)
                  </div>
                  {ctxMenu.actions.map((act) => (
                    <button
                      key={act.id}
                      type="button"
                      onClick={(e) => void runContextAction(act, e.shiftKey)}
                      className="flex w-full flex-col rounded px-2 py-1.5 text-left hover:bg-surface-elevated cursor-pointer"
                    >
                      <span className="flex items-center gap-1.5 font-medium">
                        <Play className="h-3 w-3 text-emerald-400" />
                        {act.label}
                      </span>
                      <span className="truncate font-mono text-[10px] text-muted pl-4">
                        {act.command_preview}
                      </span>
                    </button>
                  ))}
                </>
              )}

              <div className="my-1 border-t" />
              <button
                type="button"
                onClick={() => {
                  const entry = ctxMenu.entry!;
                  const targets =
                    selectedPaths.has(entry.path) && selectedEntries.length > 1
                      ? selectedEntries
                      : [entry];
                  setCtxMenu(null);
                  setDialog({ kind: "delete", entries: targets, useSudo: false });
                }}
                className="flex w-full items-center gap-1.5 rounded px-2 py-1.5 text-rose-400 hover:bg-rose-500/15 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {selectedPaths.has(ctxMenu.entry.path) &&
                selectedEntries.length > 1
                  ? `Delete (${selectedEntries.length} items)`
                  : "Delete"}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  setCtxMenu(null);
                  setDialog({ kind: "new_file", name: "" });
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <FilePlus className="h-3.5 w-3.5 text-emerald-400" />
                New File in {cwd}
              </button>
              <button
                type="button"
                onClick={() => {
                  setCtxMenu(null);
                  setDialog({ kind: "new_folder", name: "", useSudo: false });
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <FolderPlus className="h-3.5 w-3.5 text-sky-400" />
                New Folder in {cwd}
              </button>
              <button
                type="button"
                onClick={() => {
                  setCtxMenu(null);
                  void handleUploadFiles();
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <Upload className="h-3.5 w-3.5 text-primary" />
                Upload File(s) Here
              </button>
              <button
                type="button"
                onClick={() => {
                  setCtxMenu(null);
                  void handleUploadFolders();
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <FolderPlus className="h-3.5 w-3.5 text-primary" />
                Upload Folder(s) Here
              </button>
              <div className="my-1 border-t" />
              <button
                type="button"
                onClick={() => {
                  setCtxMenu(null);
                  void handleCopyPaths([cwd]);
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5 text-muted" />
                Copy Current Path
              </button>
              <button
                type="button"
                onClick={() => {
                  setCtxMenu(null);
                  void loadDirectory(cwd, { recordHistory: false });
                }}
                className="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-elevated cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5 text-muted" />
                Refresh
              </button>
            </>
          )}
        </div>
      )}

      {/* Native-Style React Action & Sudo Escalation Dialog */}
      {dialog && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4"
          onClick={() => setDialog(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-lg border bg-surface shadow-2xl overflow-hidden text-xs"
          >
            <div className="flex items-center justify-between border-b px-4 py-2.5 font-semibold text-sm">
              <span className="flex items-center gap-2">
                {dialog.kind === "new_file" && (
                  <>
                    <FilePlus className="h-4 w-4 text-emerald-400" />
                    New Remote File
                  </>
                )}
                {dialog.kind === "new_folder" && (
                  <>
                    <FolderPlus className="h-4 w-4 text-sky-400" />
                    New Remote Folder
                  </>
                )}
                {dialog.kind === "rename" && (
                  <>
                    <Edit3 className="h-4 w-4 text-primary" />
                    Rename / Move
                  </>
                )}
                {dialog.kind === "chmod" && (
                  <>
                    <Shield className="h-4 w-4 text-amber-400" />
                    Change Permissions (chmod)
                  </>
                )}
                {dialog.kind === "delete" && (
                  <>
                    <Trash2 className="h-4 w-4 text-rose-400" />
                    Confirm Delete
                  </>
                )}
                {dialog.kind === "edit_command" && (
                  <>
                    <Terminal className="h-4 w-4 text-amber-400" />
                    Edit Command Before Run
                  </>
                )}
                {dialog.kind === "sudo_retry" && (
                  <>
                    <KeyRound className="h-4 w-4 text-rose-400" />
                    Elevation Required (sudo)
                  </>
                )}
              </span>
              <button
                type="button"
                onClick={() => setDialog(null)}
                className="rounded p-1 text-muted hover:text-foreground cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="p-4 space-y-3">
              {dialog.kind === "new_file" && (
                <>
                  <label className="block space-y-1">
                    <span className="text-muted">
                      File name (in{" "}
                      <code className="text-foreground">{cwd}</code>)
                    </span>
                    <input
                      value={dialog.name}
                      onChange={(e) =>
                        setDialog({ ...dialog, name: e.target.value })
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitDialog();
                        if (e.key === "Escape") setDialog(null);
                      }}
                      placeholder="docker-compose.yml"
                      autoFocus
                      className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                    />
                  </label>
                  <p className="text-[11px] text-muted">
                    Opens immediately in CodeMirror 6 with syntax highlighting,
                    Diff, Snapshot rollback, and automatic{" "}
                    <code className="text-foreground">sudo tee</code> if needed.
                  </p>
                </>
              )}

              {dialog.kind === "new_folder" && (
                <>
                  <label className="block space-y-1">
                    <span className="text-muted">
                      Folder name (in{" "}
                      <code className="text-foreground">{cwd}</code>)
                    </span>
                    <input
                      value={dialog.name}
                      onChange={(e) =>
                        setDialog({ ...dialog, name: e.target.value })
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitDialog();
                        if (e.key === "Escape") setDialog(null);
                      }}
                      placeholder="docker-data"
                      autoFocus
                      className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                    />
                  </label>
                  {!session.sftp_only && (
                    <label className="flex items-center gap-2 text-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dialog.useSudo}
                        onChange={(e) =>
                          setDialog({ ...dialog, useSudo: e.target.checked })
                        }
                      />
                      <span>
                        Create elevated with{" "}
                        <code className="font-mono text-foreground">sudo mkdir -p</code>
                      </span>
                    </label>
                  )}
                </>
              )}

              {dialog.kind === "rename" && (
                <>
                  <label className="block space-y-1">
                    <span className="text-muted">
                      New name or path for{" "}
                      <code className="text-foreground">
                        {dialog.entry.name}
                      </code>
                    </span>
                    <input
                      value={dialog.newName}
                      onChange={(e) =>
                        setDialog({ ...dialog, newName: e.target.value })
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitDialog();
                        if (e.key === "Escape") setDialog(null);
                      }}
                      autoFocus
                      className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                    />
                  </label>
                  {!session.sftp_only && (
                    <label className="flex items-center gap-2 text-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dialog.useSudo}
                        onChange={(e) =>
                          setDialog({ ...dialog, useSudo: e.target.checked })
                        }
                      />
                      <span>
                        Rename elevated with{" "}
                        <code className="font-mono text-foreground">sudo mv</code>
                      </span>
                    </label>
                  )}
                </>
              )}

              {dialog.kind === "chmod" && (
                <>
                  <label className="block space-y-1">
                    <span className="text-muted">
                      Octal mode for{" "}
                      <code className="text-foreground">
                        {dialog.entries.length === 1
                          ? dialog.entries[0].path
                          : `${dialog.entries.length} selected items`}
                      </code>
                    </span>
                    <input
                      value={dialog.mode}
                      onChange={(e) =>
                        setDialog({ ...dialog, mode: e.target.value })
                      }
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void submitDialog();
                        if (e.key === "Escape") setDialog(null);
                      }}
                      placeholder="0644"
                      autoFocus
                      className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary tabular-nums"
                    />
                  </label>
                  <div className="flex gap-1.5">
                    {["0600", "0644", "0755", "0775"].map((presetMode) => (
                      <button
                        key={presetMode}
                        type="button"
                        onClick={() =>
                          setDialog({ ...dialog, mode: presetMode })
                        }
                        className="rounded border bg-background px-2 py-0.5 font-mono text-[11px] hover:border-primary cursor-pointer"
                      >
                        {presetMode}
                      </button>
                    ))}
                  </div>
                  {!session.sftp_only && (
                    <label className="flex items-center gap-2 text-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dialog.useSudo}
                        onChange={(e) =>
                          setDialog({ ...dialog, useSudo: e.target.checked })
                        }
                      />
                      <span>
                        Apply elevated with{" "}
                        <code className="font-mono text-foreground">sudo chmod</code>
                      </span>
                    </label>
                  )}
                </>
              )}

              {dialog.kind === "delete" && (
                <>
                  {session.environment === "prod" && (
                    <div className="flex items-center gap-2 rounded-md border border-rose-500/50 bg-rose-500/15 px-3 py-2 text-[11px] font-medium text-rose-300">
                      <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
                      <span>
                        STRICT profile host ({session.host_alias}): deletion is
                        irreversible!
                      </span>
                    </div>
                  )}
                  {dialog.entries.length === 1 ? (
                    <p className="text-foreground">
                      Permanently delete{" "}
                      <code className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-rose-400">
                        {dialog.entries[0].path}
                      </code>
                      {dialog.entries[0].is_dir && dialog.useSudo
                        ? " (recursively via rm -rf)"
                        : ""}
                      ?
                    </p>
                  ) : (
                    <div className="space-y-1.5">
                      <p className="text-foreground font-medium">
                        Permanently delete {dialog.entries.length} selected items?
                      </p>
                      <div className="max-h-28 overflow-y-auto rounded border bg-background p-2 font-mono text-[11px] text-rose-300 space-y-0.5">
                        {dialog.entries.map((it) => (
                          <div key={it.path} className="truncate">
                            {it.is_dir ? "[DIR] " : ""}
                            {it.path}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  {!session.sftp_only && (
                    <label className="flex items-center gap-2 text-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={dialog.useSudo}
                        onChange={(e) =>
                          setDialog({ ...dialog, useSudo: e.target.checked })
                        }
                      />
                      <span>
                        Delete elevated with{" "}
                        <code className="font-mono text-foreground">
                          sudo rm
                          {dialog.entries.some((it) => it.is_dir) ? " -rf" : " -f"}
                        </code>
                      </span>
                    </label>
                  )}
                </>
              )}

              {dialog.kind === "edit_command" && (
                <label className="block space-y-1">
                  <span className="text-muted">
                    POSIX command to execute in {cwd}
                  </span>
                  <input
                    value={dialog.command}
                    onChange={(e) =>
                      setDialog({ ...dialog, command: e.target.value })
                    }
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void submitDialog();
                      if (e.key === "Escape") setDialog(null);
                    }}
                    autoFocus
                    className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                  />
                </label>
              )}

              {dialog.kind === "sudo_retry" && (
                <>
                  <p className="text-muted">
                    Permission denied via standard SFTP. Unlock{" "}
                    <code className="text-foreground">sudo</code> for{" "}
                    <code className="text-foreground">{session.user}</code>{" "}
                    (stored in zeroized RAM for 10m) to run:
                  </p>
                  <pre className="rounded border bg-background p-2 font-mono text-[11px] text-amber-300 overflow-x-auto">
                    {dialog.commandPreview}
                  </pre>
                  {dialog.error && (
                    <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-400 break-words">
                      {dialog.error}
                    </div>
                  )}
                  <input
                    type="password"
                    value={dialog.password}
                    onChange={(e) =>
                      setDialog({ ...dialog, password: e.target.value })
                    }
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void submitDialog();
                      if (e.key === "Escape") setDialog(null);
                    }}
                    placeholder={`Enter sudo password for ${session.user}`}
                    autoFocus
                    className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-rose-500"
                  />
                </>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 border-t bg-surface-elevated/40 px-4 py-2.5">
              <button
                type="button"
                onClick={() => setDialog(null)}
                className="rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={dialogBusy}
                onClick={() => void submitDialog()}
                className={cn(
                  "rounded-md px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer disabled:opacity-50",
                  dialog.kind === "delete" || dialog.kind === "sudo_retry"
                    ? "bg-rose-600 hover:bg-rose-500"
                    : "bg-primary hover:opacity-90"
                )}
              >
                {dialog.kind === "new_file"
                  ? "Create & Edit"
                  : dialog.kind === "new_folder"
                    ? "Create Folder"
                    : dialog.kind === "rename"
                      ? "Rename"
                      : dialog.kind === "chmod"
                        ? "Apply Permissions"
                        : dialog.kind === "delete"
                          ? "Delete"
                          : dialog.kind === "sudo_retry"
                            ? "Unlock sudo & Retry"
                            : "Run Command"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Quick Editor (CodeMirror 6, lazy-loaded) + Diff + Snapshot Modal */}
      {editorState && (
        <Suspense
          fallback={
            <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/50 font-mono text-xs text-muted">
              Loading CodeMirror 6 editor...
            </div>
          }
        >
          <QuickEditorModal
            session={session}
            path={editorState.path}
            initialContent={editorState.content}
            initialSha256={editorState.initialSha256}
            hadInvalidUtf8={editorState.hadInvalidUtf8}
            isNewFile={editorState.isNewFile}
            readOnly={editorState.readOnly}
            truncatedTotalBytes={editorState.truncatedTotalBytes}
            onClose={() => setEditorState(null)}
            onSaved={() => {
              onRefreshAudit();
              void loadDirectory(cwd);
            }}
          />
        </Suspense>
      )}
    </div>
  );
}

function VerdictBadge({
  verdict,
  compact = false,
}: {
  verdict: PathAccessVerdict;
  compact?: boolean;
}) {
  const pad = compact ? "px-1 py-0 text-[9px]" : "px-1.5 py-0.5 text-[10px]";
  const iconCls = compact ? "h-2.5 w-2.5" : "h-3 w-3";
  switch (verdict) {
    case "secret_blocked":
      return (
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded border border-rose-500/35 bg-rose-500/15 font-medium text-rose-400",
            pad
          )}
        >
          <ShieldAlert className={iconCls} /> Secret Shield
        </span>
      );
    case "out_of_scope":
      return (
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded border border-border bg-surface-elevated text-muted",
            pad
          )}
        >
          <EyeOff className={iconCls} /> Hidden from AI
        </span>
      );
    case "read_only":
      return (
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 font-medium text-amber-400",
            pad
          )}
        >
          <Eye className={iconCls} /> AI Read-Only
        </span>
      );
    case "read_write":
      return (
        <span
          className={cn(
            "inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/15 font-medium text-primary",
            pad
          )}
        >
          <ShieldCheck className={iconCls} /> AI Read & Diff
        </span>
      );
  }
}
