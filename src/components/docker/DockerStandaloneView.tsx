import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  AlertTriangle,
  Box,
  Database,
  Eye,
  EyeOff,
  FolderOpen,
  HardDrive,
  KeyRound,
  Layers,
  List,
  Loader2,
  Network,
  Play,
  RefreshCw,
  RotateCw,
  ScrollText,
  ShieldAlert,
  Square,
  Terminal,
  X,
} from "lucide-react";

import {
  dockerContainerAction,
  dockerContainerLogs,
  dockerGetOverview,
  setSudoPassword,
  type DockerContainer,
  type DockerContainerAction,
  type DockerMount,
  type DockerOverview,
  type SessionSummary,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";

interface DockerStandaloneViewProps {
  session: SessionSummary;
  onRefreshAudit: () => void;
}

type ContainerFilter = "all" | "running" | "issues";
type DockerViewMode = "list" | "map";

type TopologyFocus =
  | { kind: "container"; key: string }
  | { kind: "network"; key: string }
  | { kind: "mount"; key: string }
  | null;

interface BaseEdge {
  id: string;
  d: string;
  kind: "network" | "volume" | "bind";
  containerId: string;
  targetKind: "network" | "mount";
  targetKey: string;
}

const ALL_STACKS_SCOPE = "__all__";

function validateSafeRef(container: DockerContainer): string {
  const candidate = container.name || container.id;
  if (/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(candidate)) {
    return candidate;
  }
  if (/^[A-Za-z0-9]+$/.test(container.id)) {
    return container.id;
  }
  return container.id.replace(/[^A-Za-z0-9_.-]/g, "");
}

function posixQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * Deduplicates IPv4/IPv6 published port mappings (`0.0.0.0:18303->8000/tcp`,
 * `[::]:18303->8000/tcp` => `:18303->8000`) and separates internal EXPOSE-only
 * ports so complex stacks stay scannable.
 */
function summarizePublishedPorts(portsStr: string): {
  published: string[];
  internalCount: number;
} {
  if (!portsStr.trim()) return { published: [], internalCount: 0 };
  const pubSet = new Set<string>();
  let internalCount = 0;

  for (const raw of portsStr.split(",")) {
    const part = raw.trim();
    if (!part) continue;
    const arrowIdx = part.indexOf("->");
    if (arrowIdx === -1) {
      internalCount++;
      continue;
    }

    let left = part.slice(0, arrowIdx).trim();
    let right = part.slice(arrowIdx + 2).trim();

    if (left.startsWith("0.0.0.0:")) {
      left = ":" + left.slice("0.0.0.0:".length);
    } else if (left.startsWith("[::]:")) {
      left = ":" + left.slice("[::]:".length);
    } else if (left.startsWith(":::")) {
      left = ":" + left.slice(":::".length);
    }

    if (right.endsWith("/tcp")) {
      right = right.slice(0, -4);
    }

    pubSet.add(`${left} -> ${right}`);
  }

  return { published: Array.from(pubSet), internalCount };
}

function isAnonymousHashVolume(m: DockerMount): boolean {
  if (m.kind !== "volume") return false;
  const candidate = (m.name || m.source || "").trim();
  return /^[a-f0-9]{48,64}$/i.test(candidate);
}

function formatMountKey(kind: string, name: string, source: string): string {
  if (kind === "volume" && name) return `vol:${name}`;
  if (source) return `${kind}:${source}`;
  return `${kind}:${name}`;
}

export function DockerStandaloneView({
  session,
  onRefreshAudit,
}: DockerStandaloneViewProps) {
  const { requestNavigate, runInTerminal, updateSession } = useWorkspaceStore();

  const [overview, setOverview] = useState<DockerOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [useSudo, setUseSudo] = useState(false);
  const useSudoRef = useRef(false);
  useSudoRef.current = useSudo;

  const [sudoPwInput, setSudoPwInput] = useState("");
  const [sudoReauthPrompt, setSudoReauthPrompt] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [viewMode, setViewMode] = useState<DockerViewMode>("list");
  const [filterMode, setFilterMode] = useState<ContainerFilter>("all");
  const [searchText, setSearchText] = useState("");
  const [mapScope, setMapScope] = useState<string>("auto");
  const [showAnonVolumes, setShowAnonVolumes] = useState(false);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);

  const [confirmAction, setConfirmAction] = useState<{
    container: DockerContainer;
    action: DockerContainerAction;
  } | null>(null);

  const [logPanel, setLogPanel] = useState<{
    container: DockerContainer;
    content: string;
    filter: string;
    following: boolean;
    loading: boolean;
  } | null>(null);

  const [hoveredFocus, setHoveredFocus] = useState<TopologyFocus>(null);
  const [pinnedFocus, setPinnedFocus] = useState<TopologyFocus>(null);
  const activeFocus = hoveredFocus ?? pinnedFocus;

  const setHoveredSafe = useCallback((next: TopologyFocus) => {
    setHoveredFocus((prev) => {
      if (prev === next) return prev;
      if (prev && next && prev.kind === next.kind && prev.key === next.key) {
        return prev;
      }
      return next;
    });
  }, []);

  const overviewSeqRef = useRef(0);
  const overviewInFlightRef = useRef(false);
  const logSeqRef = useRef(0);
  const logInFlightRef = useRef(false);

  // 2-Column Topology SVG measurement refs (geometry completely decoupled from hover!)
  const mapCanvasRef = useRef<HTMLDivElement | null>(null);
  const containerRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const netRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const mountRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const [baseEdges, setBaseEdges] = useState<BaseEdge[]>([]);

  const loadOverview = useCallback(
    async (elevateOverride?: boolean, background = false) => {
      if (background && overviewInFlightRef.current) return;
      const reqSeq = ++overviewSeqRef.current;
      const elevate = elevateOverride ?? useSudoRef.current;
      overviewInFlightRef.current = true;
      if (!background) setLoading(true);
      setError(null);
      try {
        const data = await dockerGetOverview(session.session_id, elevate);
        if (reqSeq !== overviewSeqRef.current) return;
        setOverview(data);
        if (data.used_sudo) setUseSudo(true);
        setSudoReauthPrompt(false);
      } catch (err) {
        if (reqSeq !== overviewSeqRef.current) return;
        setError(String(err));
      } finally {
        overviewInFlightRef.current = false;
        if (reqSeq === overviewSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [session.session_id]
  );

  useEffect(() => {
    void loadOverview(undefined, false);
  }, [loadOverview]);

  useEffect(() => {
    if (!autoRefresh) return;
    const t = setInterval(() => {
      void loadOverview(undefined, true);
    }, 10000);
    return () => clearInterval(t);
  }, [autoRefresh, loadOverview]);

  const fetchLogs = useCallback(
    async (container: DockerContainer, silent = false) => {
      if (silent && logInFlightRef.current) return;
      const reqSeq = ++logSeqRef.current;
      logInFlightRef.current = true;
      if (!silent) {
        setLogPanel((prev) => ({
          container,
          content: prev?.container.id === container.id ? prev.content : "",
          filter: prev?.container.id === container.id ? prev.filter : "",
          following: prev?.container.id === container.id ? prev.following : false,
          loading: true,
        }));
      }
      try {
        const text = await dockerContainerLogs({
          sessionId: session.session_id,
          containerId: validateSafeRef(container),
          tailLines: 200,
          useSudo: useSudoRef.current,
        });
        if (reqSeq !== logSeqRef.current) return;
        setLogPanel((prev) =>
          prev && prev.container.id === container.id
            ? { ...prev, content: text || "(no logs yet)", loading: false }
            : {
                container,
                content: text || "(no logs yet)",
                filter: "",
                following: false,
                loading: false,
              }
        );
      } catch (err) {
        if (reqSeq !== logSeqRef.current) return;
        const msg = String(err);
        if (msg.toLowerCase().includes("sudo password required")) {
          setSudoReauthPrompt(true);
        }
        setLogPanel((prev) =>
          prev
            ? { ...prev, content: `Error: ${msg}`, loading: false }
            : null
        );
      } finally {
        logInFlightRef.current = false;
      }
    },
    [session.session_id]
  );

  useEffect(() => {
    if (!logPanel?.following) return;
    const container = logPanel.container;
    const t = setInterval(() => {
      void fetchLogs(container, true);
    }, 2500);
    return () => clearInterval(t);
  }, [logPanel?.following, logPanel?.container, fetchLogs]);

  const executeAction = async (
    container: DockerContainer,
    action: DockerContainerAction
  ) => {
    setActionBusyId(container.id);
    setError(null);
    try {
      await dockerContainerAction({
        sessionId: session.session_id,
        containerId: validateSafeRef(container),
        action,
        useSudo: useSudoRef.current,
      });
      onRefreshAudit();
      await loadOverview(undefined, false);
    } catch (err) {
      const msg = String(err);
      const lower = msg.toLowerCase();
      if (
        lower.includes("sudo password required") ||
        lower.includes("permission denied")
      ) {
        setSudoReauthPrompt(true);
      }
      setError(msg);
    } finally {
      setActionBusyId(null);
      setConfirmAction(null);
    }
  };

  const requestAction = (
    container: DockerContainer,
    action: DockerContainerAction
  ) => {
    if (session.environment === "prod" || action === "stop") {
      setConfirmAction({ container, action });
    } else {
      void executeAction(container, action);
    }
  };

  const openShell = (container: DockerContainer) => {
    const safeRef = validateSafeRef(container);
    const cmd = `docker exec -it ${posixQuote(safeRef)} sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'\n`;
    runInTerminal(session.session_id, useSudoRef.current ? `sudo ${cmd}` : cmd);
  };

  const unlockDockerWithSudo = async () => {
    if (!sudoPwInput) return;
    setLoading(true);
    setError(null);
    try {
      const updated = await setSudoPassword(
        session.session_id,
        sudoPwInput,
        600
      );
      updateSession(updated);
      setSudoPwInput("");
      setUseSudo(true);
      useSudoRef.current = true;
      setSudoReauthPrompt(false);
      await loadOverview(true, false);
    } catch (err) {
      setError(String(err));
      setLoading(false);
    }
  };

  const visibleContainers = useMemo(() => {
    if (!overview) return [];
    const q = searchText.trim().toLowerCase();
    return overview.containers.filter((c) => {
      if (filterMode === "running" && c.state.toLowerCase() !== "running") {
        return false;
      }
      if (
        filterMode === "issues" &&
        c.state.toLowerCase() === "running" &&
        !c.is_unhealthy
      ) {
        return false;
      }
      if (
        q &&
        !c.name.toLowerCase().includes(q) &&
        !c.image.toLowerCase().includes(q) &&
        !(c.compose_project ?? "").toLowerCase().includes(q) &&
        !(c.networks ?? []).some((n) => n.toLowerCase().includes(q)) &&
        !(c.mounts ?? []).some(
          (m) =>
            m.source.toLowerCase().includes(q) ||
            m.name.toLowerCase().includes(q)
        )
      ) {
        return false;
      }
      return true;
    });
  }, [overview, filterMode, searchText]);

  const portSummariesById = useMemo(() => {
    const map = new Map<
      string,
      { published: string[]; internalCount: number }
    >();
    for (const c of overview?.containers ?? []) {
      map.set(c.id, summarizePublishedPorts(c.ports));
    }
    return map;
  }, [overview]);

  // Available Compose/Standalone stack summaries for Map scoping
  const stackSummaries = useMemo(() => {
    const map = new Map<
      string,
      { name: string; count: number; issueCount: number }
    >();
    for (const c of visibleContainers) {
      const key = c.compose_project || "Standalone";
      const cur = map.get(key) ?? { name: key, count: 0, issueCount: 0 };
      cur.count += 1;
      if (c.state.toLowerCase() !== "running" || c.is_unhealthy) {
        cur.issueCount += 1;
      }
      map.set(key, cur);
    }
    return Array.from(map.values()).sort((a, b) => {
      if ((a.issueCount > 0) !== (b.issueCount > 0)) {
        return a.issueCount > 0 ? -1 : 1;
      }
      return b.count - a.count || a.name.localeCompare(b.name);
    });
  }, [visibleContainers]);

  // Effective stack scope in Map view: auto-focus one stack on large hosts (>18 containers)
  const effectiveMapScope = useMemo(() => {
    if (stackSummaries.length <= 1) return ALL_STACKS_SCOPE;
    if (mapScope === ALL_STACKS_SCOPE) return ALL_STACKS_SCOPE;
    if (mapScope !== "auto") {
      return stackSummaries.some((s) => s.name === mapScope)
        ? mapScope
        : ALL_STACKS_SCOPE;
    }
    if (visibleContainers.length > 18 && !searchText.trim()) {
      return stackSummaries[0].name;
    }
    return ALL_STACKS_SCOPE;
  }, [mapScope, stackSummaries, visibleContainers.length, searchText]);

  const mapContainers = useMemo(() => {
    if (effectiveMapScope === ALL_STACKS_SCOPE) return visibleContainers;
    return visibleContainers.filter(
      (c) => (c.compose_project || "Standalone") === effectiveMapScope
    );
  }, [visibleContainers, effectiveMapScope]);

  // Derived 2-column topology graph (Containers <-> Networks & Mounts)
  const topology = useMemo(() => {
    const networkMap = new Map<string, string[]>();
    const namedOrBindMap = new Map<
      string,
      {
        key: string;
        kind: string;
        label: string;
        source: string;
        isAnon: boolean;
        containers: { id: string; dest: string }[];
      }
    >();
    const anonKeys = new Set<string>();
    const groupMap = new Map<string, DockerContainer[]>();

    for (const c of mapContainers) {
      const groupKey = c.compose_project || "Standalone";
      const list = groupMap.get(groupKey) ?? [];
      list.push(c);
      groupMap.set(groupKey, list);

      for (const net of c.networks ?? []) {
        const members = networkMap.get(net) ?? [];
        members.push(c.id);
        networkMap.set(net, members);
      }

      for (const m of c.mounts ?? []) {
        const mKey = formatMountKey(m.kind, m.name, m.source);
        const isAnon = isAnonymousHashVolume(m);
        if (isAnon) anonKeys.add(mKey);
        if (isAnon && !showAnonVolumes) continue;

        const existing = namedOrBindMap.get(mKey) ?? {
          key: mKey,
          kind: m.kind,
          label:
            m.kind === "volume" && m.name
              ? isAnon
                ? `${m.name.slice(0, 12)}… (anon)`
                : m.name
              : m.source || m.destination,
          source: m.source,
          isAnon,
          containers: [],
        };
        existing.containers.push({ id: c.id, dest: m.destination });
        namedOrBindMap.set(mKey, existing);
      }
    }

    return {
      networks: Array.from(networkMap.entries())
        .map(([name, containerIds]) => ({ name, containerIds }))
        .sort((a, b) => b.containerIds.length - a.containerIds.length),
      mounts: Array.from(namedOrBindMap.values()).sort(
        (a, b) => b.containers.length - a.containers.length
      ),
      anonCount: anonKeys.size,
      groups: Array.from(groupMap.entries()).map(([project, containers]) => ({
        project,
        containers,
      })),
    };
  }, [mapContainers, showAnonVolumes]);

  // Compute highlighted neighborhood for active hover/pin focus
  const highlightSet = useMemo(() => {
    const containers = new Set<string>();
    const networks = new Set<string>();
    const mounts = new Set<string>();

    if (!activeFocus) {
      return { active: false, containers, networks, mounts };
    }

    if (activeFocus.kind === "container") {
      const c = mapContainers.find((x) => x.id === activeFocus.key);
      if (c) {
        containers.add(c.id);
        for (const n of c.networks ?? []) networks.add(n);
        for (const m of c.mounts ?? []) {
          if (!isAnonymousHashVolume(m) || showAnonVolumes) {
            mounts.add(formatMountKey(m.kind, m.name, m.source));
          }
        }
      }
    } else if (activeFocus.kind === "network") {
      networks.add(activeFocus.key);
      for (const c of mapContainers) {
        if ((c.networks ?? []).includes(activeFocus.key)) {
          containers.add(c.id);
        }
      }
    } else if (activeFocus.kind === "mount") {
      mounts.add(activeFocus.key);
      for (const c of mapContainers) {
        if (
          (c.mounts ?? []).some(
            (m) => formatMountKey(m.kind, m.name, m.source) === activeFocus.key
          )
        ) {
          containers.add(c.id);
        }
      }
    }

    return { active: true, containers, networks, mounts };
  }, [activeFocus, mapContainers, showAnonVolumes]);

  // Recompute static Bezier curve geometry ONLY when layout/nodes change (never on hover!)
  const recomputeEdges = useCallback(() => {
    const canvas = mapCanvasRef.current;
    if (!canvas || viewMode !== "map") {
      setBaseEdges([]);
      return;
    }
    const base = canvas.getBoundingClientRect();
    const next: BaseEdge[] = [];

    const bezier = (x1: number, y1: number, x2: number, y2: number) => {
      const dx = Math.max(28, Math.abs(x2 - x1) * 0.48);
      return `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
    };

    for (const c of mapContainers) {
      const cEl = containerRefs.current.get(c.id);
      if (!cEl) continue;
      const cRect = cEl.getBoundingClientRect();
      const cRightX = cRect.right - base.left;
      const cMidY = cRect.top - base.top + cRect.height / 2;

      for (const net of c.networks ?? []) {
        const nEl = netRefs.current.get(net);
        if (!nEl) continue;
        const nRect = nEl.getBoundingClientRect();
        const x2 = nRect.left - base.left;
        const y2 = nRect.top - base.top + nRect.height / 2;
        next.push({
          id: `net-${c.id}-${net}`,
          d: bezier(cRightX, cMidY, x2, y2),
          kind: "network",
          containerId: c.id,
          targetKind: "network",
          targetKey: net,
        });
      }

      for (const m of c.mounts ?? []) {
        if (isAnonymousHashVolume(m) && !showAnonVolumes) continue;
        const mKey = formatMountKey(m.kind, m.name, m.source);
        const mEl = mountRefs.current.get(mKey);
        if (!mEl) continue;
        const mRect = mEl.getBoundingClientRect();
        const x2 = mRect.left - base.left;
        const y2 = mRect.top - base.top + mRect.height / 2;
        next.push({
          id: `mnt-${c.id}-${mKey}`,
          d: bezier(cRightX, cMidY, x2, y2),
          kind: m.kind === "bind" ? "bind" : "volume",
          containerId: c.id,
          targetKind: "mount",
          targetKey: mKey,
        });
      }
    }

    setBaseEdges(next);
  }, [viewMode, mapContainers, showAnonVolumes]);

  useLayoutEffect(() => {
    const raf = requestAnimationFrame(() => recomputeEdges());
    return () => cancelAnimationFrame(raf);
  }, [recomputeEdges, overview, logPanel, pinnedFocus]);

  useEffect(() => {
    if (viewMode !== "map" || !mapCanvasRef.current) return;
    let rafId: number | null = null;
    const ro = new ResizeObserver(() => {
      if (rafId !== null) cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        rafId = null;
        recomputeEdges();
      });
    });
    ro.observe(mapCanvasRef.current);
    return () => {
      if (rafId !== null) cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, [viewMode, recomputeEdges]);

  const renderedEdges = useMemo(() => {
    const isDense = baseEdges.length > 100;
    const out: { id: string; d: string; kind: BaseEdge["kind"]; active: boolean; dimmed: boolean }[] = [];
    for (let i = 0; i < baseEdges.length; i++) {
      const edge = baseEdges[i];
      const active =
        highlightSet.active &&
        highlightSet.containers.has(edge.containerId) &&
        (edge.targetKind === "network"
          ? highlightSet.networks.has(edge.targetKey)
          : highlightSet.mounts.has(edge.targetKey));

      if (isDense) {
        if (highlightSet.active) {
          if (!active) continue;
        } else if (i >= 80) {
          break;
        }
      }

      out.push({
        id: edge.id,
        d: edge.d,
        kind: edge.kind,
        active,
        dimmed: highlightSet.active && !active,
      });
    }
    return out;
  }, [baseEdges, highlightSet]);

  const focusSummaryText = useMemo(() => {
    if (!activeFocus) {
      const sharedNets = topology.networks.filter(
        (n) => n.containerIds.length > 1
      ).length;
      return `Showing ${mapContainers.length} container(s) · ${topology.networks.length} network(s) (${sharedNets} shared) · Click any node to highlight links & quick actions.`;
    }
    if (activeFocus.kind === "network") {
      const members = mapContainers
        .filter((c) => (c.networks ?? []).includes(activeFocus.key))
        .map((c) => c.name);
      return `Network "${activeFocus.key}" connects ${members.length} peer(s): ${members.join(", ")}`;
    }
    if (activeFocus.kind === "container") {
      const c = mapContainers.find((x) => x.id === activeFocus.key);
      if (!c) return "";
      const peers = new Set<string>();
      for (const net of c.networks ?? []) {
        for (const other of mapContainers) {
          if (other.id !== c.id && (other.networks ?? []).includes(net)) {
            peers.add(other.name);
          }
        }
      }
      return `${c.name}: ${(c.networks ?? []).length} net(s) · ${peers.size} peer(s)${peers.size ? ` (${Array.from(peers).slice(0, 6).join(", ")}${peers.size > 6 ? "…" : ""})` : ""} · ${(c.mounts ?? []).length} mount(s)`;
    }
    const m = topology.mounts.find((x) => x.key === activeFocus.key);
    if (!m) return "";
    const names = m.containers
      .map((mc) => mapContainers.find((c) => c.id === mc.id)?.name)
      .filter(Boolean);
    return `${m.kind.toUpperCase()} "${m.label}" mounted in: ${names.join(", ")}`;
  }, [activeFocus, topology, mapContainers]);

  const mode = overview?.mode;
  const isOrchestrated =
    mode?.kind === "kubernetes" || mode?.kind === "swarm";
  const isStandalone = mode?.kind === "standalone";
  const stoppedOrIssueCount = overview
    ? overview.containers.filter(
        (c) => c.state.toLowerCase() !== "running" || c.is_unhealthy
      ).length
    : 0;

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background overflow-hidden">
      {/* Toolbar */}
      <div className="flex h-9 shrink-0 items-center justify-between border-b bg-surface/70 px-4 text-xs">
        <div className="flex items-center gap-2 min-w-0">
          <Box className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
          <span className="font-semibold">Docker Standalone</span>
          {overview?.docker_version && (
            <span className="rounded border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-muted">
              v{overview.docker_version}
            </span>
          )}
          {overview?.used_sudo && (
            <span className="rounded border border-amber-500/40 bg-amber-500/12 px-1.5 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-300">
              sudo
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <div
            className="flex items-center rounded border border-border bg-surface p-0.5"
            role="group"
            aria-label="Docker view mode"
          >
            <button
              type="button"
              onClick={() => setViewMode("list")}
              className={cn(
                "flex h-6 items-center gap-1 rounded px-2 text-[11px] font-medium cursor-pointer transition-colors",
                viewMode === "list"
                  ? "bg-surface-elevated text-foreground"
                  : "text-muted hover:text-foreground"
              )}
              title="Container list view"
            >
              <List className="h-3 w-3" />
              List
            </button>
            <button
              type="button"
              onClick={() => setViewMode("map")}
              className={cn(
                "flex h-6 items-center gap-1 rounded px-2 text-[11px] font-medium cursor-pointer transition-colors",
                viewMode === "map"
                  ? "bg-primary/15 text-primary"
                  : "text-muted hover:text-foreground"
              )}
              title="Visual Topology Map (Stacks, Networks & Volumes)"
            >
              <Layers className="h-3 w-3" />
              Map
            </button>
          </div>

          <button
            type="button"
            onClick={() => setAutoRefresh((v) => !v)}
            className={cn(
              "flex h-7 items-center rounded border px-2.5 font-mono text-[10px] cursor-pointer transition-colors",
              autoRefresh
                ? "border-emerald-500/50 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400"
                : "border-border text-muted hover:text-foreground"
            )}
          >
            {autoRefresh ? "● Auto 10s" : "Auto 10s"}
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadOverview(undefined, false)}
            className="flex h-7 items-center gap-1 rounded border bg-surface px-2.5 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={cn("h-3 w-3", loading && "animate-spin")} />
            Refresh
          </button>
        </div>
      </div>

      <div className="flex min-h-0 flex-1 overflow-hidden">
        <div className="min-w-0 flex-1 overflow-y-auto p-4 space-y-4">
          {error && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 font-mono text-xs text-rose-700 dark:text-rose-400">
              {error}
            </div>
          )}

          {sudoReauthPrompt && mode?.kind !== "permission_denied" && (
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs">
              <KeyRound className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0" />
              <span className="text-amber-800 dark:text-amber-200">
                Sudo cache expired — re-enter password for{" "}
                <code className="font-mono">{session.user}</code>:
              </span>
              <input
                type="password"
                value={sudoPwInput}
                onChange={(e) => setSudoPwInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void unlockDockerWithSudo();
                }}
                placeholder={`sudo password for ${session.user}`}
                className="w-48 rounded border bg-background px-2 py-1 font-mono text-xs outline-none focus:border-primary"
              />
              <button
                type="button"
                onClick={() => void unlockDockerWithSudo()}
                className="rounded bg-amber-500 px-3 py-1 font-semibold text-slate-950 hover:bg-amber-400 cursor-pointer"
              >
                Unlock
              </button>
            </div>
          )}

          {loading && !overview ? (
            <div className="flex h-48 items-center justify-center gap-2 text-xs text-muted">
              <Loader2 className="h-4 w-4 animate-spin text-primary" />
              <span>Detecting Docker runtime on {session.host_alias}...</span>
            </div>
          ) : mode?.kind === "not_installed" ? (
            <div className="rounded-lg border bg-surface p-6 text-center space-y-2">
              <Box className="mx-auto h-8 w-8 text-muted/60" />
              <div className="text-sm font-semibold">
                Docker CLI not installed on this server
              </div>
              <p className="text-xs text-muted">
                This module activates automatically on hosts with standalone Docker.
              </p>
            </div>
          ) : mode?.kind === "permission_denied" ? (
            <div className="mx-auto max-w-md rounded-lg border border-amber-500/40 bg-surface p-5 space-y-3 text-xs">
              <div className="flex items-center gap-2 font-semibold text-amber-700 dark:text-amber-300 text-sm">
                <KeyRound className="h-4 w-4" />
                <span>Docker socket requires elevated privileges</span>
              </div>
              <p className="text-muted">
                User <code className="text-foreground">{session.user}</code> is not in
                the <code className="text-foreground">docker</code> group. Enter your
                sudo password (held in zeroized RAM for 10m) to inspect containers:
              </p>
              <div className="flex gap-2">
                <input
                  type="password"
                  value={sudoPwInput}
                  onChange={(e) => setSudoPwInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void unlockDockerWithSudo();
                  }}
                  placeholder={`sudo password for ${session.user}`}
                  className="flex-1 rounded border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                />
                <button
                  type="button"
                  onClick={() => void unlockDockerWithSudo()}
                  className="rounded bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 cursor-pointer"
                >
                  Unlock
                </button>
              </div>
            </div>
          ) : mode?.kind === "daemon_unavailable" ? (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-800 dark:text-amber-200 space-y-1">
              <div className="font-semibold">Docker daemon unavailable</div>
              <div className="font-mono text-[11px] opacity-85">{mode.message}</div>
            </div>
          ) : overview ? (
            <>
              {/* Orchestrator Detection Guard Banner */}
              {isOrchestrated && (
                <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/50 bg-amber-500/12 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                  <div>
                    <div className="font-semibold">
                      Orchestrated environment detected (
                      {mode?.kind === "kubernetes"
                        ? `Kubernetes: ${mode.indicator}`
                        : `Docker Swarm: ${mode?.kind === "swarm" ? mode.node_state : ""}`}
                      )
                    </div>
                    <div className="mt-0.5 text-[11px] opacity-90">
                      This module targets standalone Docker hosts only. Container
                      start/stop/restart actions are disabled to avoid conflicting with
                      your cluster orchestrator.
                    </div>
                  </div>
                </div>
              )}

              {/* Summary Strip + Filters */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setFilterMode("all")}
                    className={cn(
                      "rounded-md border px-2.5 py-1 font-mono text-[11px] cursor-pointer",
                      filterMode === "all"
                        ? "border-primary bg-primary/15 text-primary font-semibold"
                        : "bg-surface text-muted hover:text-foreground"
                    )}
                  >
                    All ({overview.containers.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterMode("running")}
                    className={cn(
                      "rounded-md border px-2.5 py-1 font-mono text-[11px] cursor-pointer",
                      filterMode === "running"
                        ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-semibold"
                        : "bg-surface text-muted hover:text-foreground"
                    )}
                  >
                    Running ({overview.running_count})
                  </button>
                  <button
                    type="button"
                    onClick={() => setFilterMode("issues")}
                    className={cn(
                      "rounded-md border px-2.5 py-1 font-mono text-[11px] cursor-pointer",
                      filterMode === "issues"
                        ? "border-rose-500/50 bg-rose-500/15 text-rose-700 dark:text-rose-300 font-semibold"
                        : overview.issue_count > 0
                          ? "border-rose-500/35 bg-surface text-rose-700 dark:text-rose-300"
                          : "bg-surface text-muted hover:text-foreground"
                    )}
                  >
                    Stopped &amp; Issues ({stoppedOrIssueCount})
                  </button>
                </div>

                <input
                  value={searchText}
                  onChange={(e) => setSearchText(e.target.value)}
                  placeholder="Filter container / network / volume..."
                  className="w-60 rounded border bg-surface px-2.5 py-1 font-mono text-[11px] outline-none focus:border-primary"
                />
              </div>

              {visibleContainers.length === 0 ? (
                <div className="rounded-lg border bg-surface p-6 text-center text-xs text-muted">
                  No containers match the current filter.
                </div>
              ) : viewMode === "list" ? (
                /* Classic List View */
                <div className="rounded-lg border bg-surface overflow-hidden">
                  <div className="divide-y divide-border/50">
                    {visibleContainers.map((c) => {
                      const running = c.state.toLowerCase() === "running";
                      const busy = actionBusyId === c.id;
                      const portSummary = portSummariesById.get(c.id) ?? {
                        published: [],
                        internalCount: 0,
                      };
                      return (
                        <div
                          key={c.id}
                          className={cn(
                            "flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 text-xs hover:bg-surface-elevated/40",
                            c.is_unhealthy && "border-l-2 border-l-rose-500 bg-rose-500/[0.04]"
                          )}
                        >
                          <div className="min-w-0 flex-1 space-y-0.5">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span
                                className={cn(
                                  "h-2 w-2 rounded-full shrink-0",
                                  c.is_unhealthy
                                    ? "bg-rose-500"
                                    : running
                                      ? "bg-emerald-500"
                                      : "bg-muted/60"
                                )}
                              />
                              <span className="font-mono font-semibold text-foreground">
                                {c.name}
                              </span>
                              {c.compose_project && (
                                <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1.5 py-0 font-mono text-[10px] text-sky-700 dark:text-sky-300">
                                  {c.compose_project}
                                </span>
                              )}
                              <span
                                className={cn(
                                  "rounded border px-1.5 py-0 font-mono text-[10px]",
                                  c.is_unhealthy
                                    ? "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300"
                                    : running
                                      ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                                      : "border-border bg-background text-muted"
                                )}
                              >
                                {c.status || c.state}
                              </span>
                            </div>

                            <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[10px] text-muted pl-4">
                              <span>{c.image}</span>
                              {portSummary.published.length > 0 && (
                                <span
                                  className="text-sky-700 dark:text-sky-300/90"
                                  title={c.ports}
                                >
                                  {portSummary.published.join(", ")}
                                </span>
                              )}
                              {c.networks?.length > 0 && (
                                <span className="text-ai">
                                  net: {c.networks.join(", ")}
                                </span>
                              )}
                              {c.mounts?.length > 0 && (
                                <span>
                                  {c.mounts.length} mount{c.mounts.length === 1 ? "" : "s"}
                                </span>
                              )}
                              <span>{c.id}</span>
                            </div>
                          </div>

                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => void fetchLogs(c)}
                              className="flex h-7 items-center gap-1 rounded border bg-background px-2 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                              title="Tail container logs"
                            >
                              <ScrollText className="h-3 w-3 text-sky-600 dark:text-sky-400" />
                              Logs
                            </button>

                            {running && isStandalone && (
                              <button
                                type="button"
                                onClick={() => openShell(c)}
                                className="flex h-7 items-center gap-1 rounded border bg-background px-2 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                                title="Open interactive shell inside container"
                              >
                                <Terminal className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                                Shell
                              </button>
                            )}

                            {c.compose_dir && (
                              <button
                                type="button"
                                onClick={() =>
                                  requestNavigate(session.session_id, c.compose_dir!)
                                }
                                className="flex h-7 items-center gap-1 rounded border bg-background px-2 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer"
                                title={`Open ${c.compose_dir} in Files`}
                              >
                                <FolderOpen className="h-3 w-3 text-amber-600 dark:text-amber-400" />
                                Compose
                              </button>
                            )}

                            {isStandalone && (
                              <>
                                {running ? (
                                  <>
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => requestAction(c, "restart")}
                                      className="flex h-7 items-center gap-1 rounded border bg-background px-2 text-[11px] text-foreground hover:bg-surface-elevated cursor-pointer disabled:opacity-50"
                                      title="Restart container"
                                    >
                                      <RotateCw
                                        className={cn(
                                          "h-3 w-3 text-amber-600 dark:text-amber-400",
                                          busy && "animate-spin"
                                        )}
                                      />
                                      Restart
                                    </button>
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => requestAction(c, "stop")}
                                      className="flex h-7 items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-2 text-[11px] text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 cursor-pointer disabled:opacity-50"
                                      title="Stop container"
                                    >
                                      <Square className="h-3 w-3" />
                                      Stop
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={busy}
                                    onClick={() => requestAction(c, "start")}
                                    className="flex h-7 items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 text-[11px] text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/25 cursor-pointer disabled:opacity-50"
                                    title="Start container"
                                  >
                                    <Play className="h-3 w-3" />
                                    Start
                                  </button>
                                )}
                              </>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : (
                /* Clean 2-Column Interactive Docker Topology Map */
                <div className="space-y-3">
                  {/* Stack Scope Selector Bar */}
                  {stackSummaries.length > 1 && (
                    <div className="flex flex-wrap items-center gap-1.5 rounded-lg border bg-surface/70 px-3 py-2 text-[11px]">
                      <span className="mr-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                        Stack Scope:
                      </span>
                      {stackSummaries.map((st) => {
                        const active = effectiveMapScope === st.name;
                        return (
                          <button
                            key={st.name}
                            type="button"
                            onClick={() => {
                              setPinnedFocus(null);
                              setMapScope(st.name);
                            }}
                            className={cn(
                              "flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[10px] cursor-pointer transition-colors",
                              active
                                ? "border-primary bg-primary/15 text-primary font-semibold"
                                : "bg-background text-muted hover:text-foreground"
                            )}
                          >
                            {st.issueCount > 0 && (
                              <span className="h-1.5 w-1.5 rounded-full bg-rose-500 shrink-0" />
                            )}
                            <span>{st.name}</span>
                            <span className="opacity-70">({st.count})</span>
                          </button>
                        );
                      })}
                      <button
                        type="button"
                        onClick={() => {
                          setPinnedFocus(null);
                          setMapScope(ALL_STACKS_SCOPE);
                        }}
                        className={cn(
                          "rounded-md border px-2 py-0.5 font-mono text-[10px] cursor-pointer transition-colors",
                          effectiveMapScope === ALL_STACKS_SCOPE
                            ? "border-primary bg-primary/15 text-primary font-semibold"
                            : "bg-background text-muted hover:text-foreground"
                        )}
                      >
                        All ({visibleContainers.length})
                      </button>
                    </div>
                  )}

                  {/* Live Focus Bar & Legend (fixed single-line height prevents hover layout shift) */}
                  <div className="flex h-9 shrink-0 flex-nowrap items-center justify-between gap-3 overflow-hidden rounded-lg border bg-surface/80 px-3.5 text-[11px]">
                    <div
                      className="flex flex-1 items-center gap-2 min-w-0 font-mono"
                      title={focusSummaryText}
                    >
                      <Network className="h-3.5 w-3.5 text-ai shrink-0" />
                      <span className="truncate text-foreground">{focusSummaryText}</span>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 font-mono text-[10px] text-muted">
                      <span className="flex items-center gap-1">
                        <span className="h-2 w-3 rounded-xs bg-indigo-500/80" /> Networks
                      </span>
                      <span className="flex items-center gap-1">
                        <span className="h-2 w-3 rounded-xs bg-emerald-500/75" /> Volumes
                      </span>
                      <span className="flex items-center gap-1">
                        <span className="h-2 w-3 rounded-xs bg-amber-500/75" /> Binds
                      </span>
                      {topology.anonCount > 0 && (
                        <button
                          type="button"
                          onClick={() => setShowAnonVolumes((v) => !v)}
                          className="flex items-center gap-1 rounded border px-1.5 py-0.5 text-muted hover:text-foreground cursor-pointer"
                          title="Toggle anonymous SHA hash Docker volumes"
                        >
                          {showAnonVolumes ? (
                            <EyeOff className="h-3 w-3" />
                          ) : (
                            <Eye className="h-3 w-3" />
                          )}
                          <span>
                            {showAnonVolumes ? "Hide" : "Show"} {topology.anonCount} anon vol
                          </span>
                        </button>
                      )}
                      {pinnedFocus && (
                        <button
                          type="button"
                          onClick={() => setPinnedFocus(null)}
                          className="rounded border px-1.5 py-0.5 text-foreground hover:bg-surface-elevated cursor-pointer"
                        >
                          Clear Pin
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Interactive 2-Column Topology Canvas + Measured SVG Overlay */}
                  <div
                    ref={mapCanvasRef}
                    className="relative overflow-x-auto rounded-lg border bg-surface/40 p-4"
                  >
                    <svg
                      className="pointer-events-none absolute inset-0 h-full w-full overflow-hidden"
                      aria-hidden="true"
                    >
                      {renderedEdges.map((edge) => {
                        const stroke =
                          edge.kind === "network"
                            ? "#6366f1"
                            : edge.kind === "volume"
                              ? "#10b981"
                              : "#f59e0b";
                        return (
                          <path
                            key={edge.id}
                            d={edge.d}
                            fill="none"
                            stroke={stroke}
                            strokeWidth={edge.active ? 2.1 : 1}
                            strokeDasharray={
                              edge.kind === "bind" ? "4 3" : undefined
                            }
                            opacity={
                              edge.dimmed ? 0.05 : edge.active ? 0.92 : 0.14
                            }
                          />
                        );
                      })}
                    </svg>

                    <div className="relative z-10 grid min-w-[640px] grid-cols-[minmax(300px,1.25fr)_minmax(240px,0.85fr)] items-start gap-12">
                      {/* Left Column: Compact Containers grouped by Compose Stack */}
                      <div className="space-y-4">
                        {topology.groups.map((grp) => (
                          <div key={grp.project} className="space-y-1.5">
                            <div className="flex items-center justify-between font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                              <span className="flex items-center gap-1.5">
                                <Box className="h-3 w-3 text-primary" />
                                {grp.project}
                              </span>
                              <span>{grp.containers.length}</span>
                            </div>

                            <div className="space-y-1.5">
                              {grp.containers.map((c) => {
                                const running = c.state.toLowerCase() === "running";
                                const isHot =
                                  highlightSet.active &&
                                  highlightSet.containers.has(c.id);
                                const isDim = highlightSet.active && !isHot;
                                const isPinned =
                                  pinnedFocus?.kind === "container" &&
                                  pinnedFocus.key === c.id;
                                const busy = actionBusyId === c.id;
                                const portSummary = portSummariesById.get(c.id) ?? {
                                  published: [],
                                  internalCount: 0,
                                };

                                return (
                                  <div
                                    key={c.id}
                                    ref={(el) => {
                                      if (el) containerRefs.current.set(c.id, el);
                                      else containerRefs.current.delete(c.id);
                                    }}
                                    onMouseEnter={() =>
                                      setHoveredSafe({
                                        kind: "container",
                                        key: c.id,
                                      })
                                    }
                                    onMouseLeave={() => setHoveredSafe(null)}
                                    onClick={() =>
                                      setPinnedFocus((prev) =>
                                        prev?.kind === "container" &&
                                        prev.key === c.id
                                          ? null
                                          : { kind: "container", key: c.id }
                                      )
                                    }
                                    className={cn(
                                      "rounded-md border bg-surface px-2.5 py-1.5 text-xs transition-colors duration-75 cursor-pointer",
                                      c.is_unhealthy && "border-rose-500/60",
                                      isHot && "border-primary ring-1 ring-inset ring-primary/40",
                                      isDim && "opacity-35"
                                    )}
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <div className="flex items-center gap-1.5 min-w-0">
                                        <span
                                          className={cn(
                                            "h-2 w-2 rounded-full shrink-0",
                                            c.is_unhealthy
                                              ? "bg-rose-500"
                                              : running
                                                ? "bg-emerald-500"
                                                : "bg-muted/60"
                                          )}
                                        />
                                        <span className="truncate font-mono text-[11px] font-semibold text-foreground">
                                          {c.name}
                                        </span>
                                      </div>

                                      <div className="flex items-center gap-1 shrink-0">
                                        {portSummary.published.slice(0, 2).map((p) => (
                                          <span
                                            key={p}
                                            className="rounded border border-sky-500/35 bg-sky-500/10 px-1 py-0 font-mono text-[9px] text-sky-700 dark:text-sky-300"
                                            title={c.ports}
                                          >
                                            {p}
                                          </span>
                                        ))}
                                        {portSummary.published.length > 2 && (
                                          <span
                                            className="rounded border bg-background px-1 font-mono text-[9px] text-muted"
                                            title={portSummary.published.join(", ")}
                                          >
                                            +{portSummary.published.length - 2}
                                          </span>
                                        )}
                                        <span
                                          className={cn(
                                            "rounded border px-1.5 py-0 font-mono text-[9px]",
                                            c.is_unhealthy
                                              ? "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300"
                                              : running
                                                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                                                : "border-border bg-background text-muted"
                                          )}
                                        >
                                          {c.state}
                                        </span>
                                      </div>
                                    </div>

                                    <div className="mt-0.5 flex items-center justify-between gap-2 pl-3.5 font-mono text-[10px] text-muted">
                                      <span className="truncate" title={c.image}>
                                        {c.image}
                                      </span>
                                      <span className="shrink-0 tabular-nums opacity-80">
                                        {(c.networks ?? []).length} net ·{" "}
                                        {(c.mounts ?? []).length} mnt
                                        {portSummary.internalCount > 0 &&
                                        portSummary.published.length === 0
                                          ? " · internal"
                                          : ""}
                                      </span>
                                    </div>

                                    {isPinned && (
                                      <div
                                        className="mt-2 flex flex-wrap items-center gap-1 border-t border-border/50 pt-1.5 pl-3.5"
                                        onClick={(e) => e.stopPropagation()}
                                      >
                                        <button
                                          type="button"
                                          onClick={() => void fetchLogs(c)}
                                          className="flex h-6 items-center gap-1 rounded border bg-background px-1.5 text-[10px] hover:bg-surface-elevated cursor-pointer"
                                          title="Logs"
                                        >
                                          <ScrollText className="h-2.5 w-2.5 text-sky-600 dark:text-sky-400" />
                                          Logs
                                        </button>
                                        {running && isStandalone && (
                                          <button
                                            type="button"
                                            onClick={() => openShell(c)}
                                            className="flex h-6 items-center gap-1 rounded border bg-background px-1.5 text-[10px] hover:bg-surface-elevated cursor-pointer"
                                            title="Open Shell"
                                          >
                                            <Terminal className="h-2.5 w-2.5 text-emerald-600 dark:text-emerald-400" />
                                            Shell
                                          </button>
                                        )}
                                        {c.compose_dir && (
                                          <button
                                            type="button"
                                            onClick={() =>
                                              requestNavigate(
                                                session.session_id,
                                                c.compose_dir!
                                              )
                                            }
                                            className="flex h-6 items-center gap-1 rounded border bg-background px-1.5 text-[10px] hover:bg-surface-elevated cursor-pointer"
                                            title={`Open ${c.compose_dir} in Files`}
                                          >
                                            <FolderOpen className="h-2.5 w-2.5 text-amber-600 dark:text-amber-400" />
                                            Compose
                                          </button>
                                        )}
                                        {isStandalone && (
                                          running ? (
                                            <>
                                              <button
                                                type="button"
                                                disabled={busy}
                                                onClick={() =>
                                                  requestAction(c, "restart")
                                                }
                                                className="flex h-6 items-center gap-1 rounded border bg-background px-1.5 text-[10px] hover:bg-surface-elevated cursor-pointer disabled:opacity-50"
                                              >
                                                <RotateCw
                                                  className={cn(
                                                    "h-2.5 w-2.5 text-amber-600 dark:text-amber-400",
                                                    busy && "animate-spin"
                                                  )}
                                                />
                                                Restart
                                              </button>
                                              <button
                                                type="button"
                                                disabled={busy}
                                                onClick={() =>
                                                  requestAction(c, "stop")
                                                }
                                                className="flex h-6 items-center gap-1 rounded border border-rose-500/35 bg-rose-500/10 px-1.5 text-[10px] text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 cursor-pointer disabled:opacity-50"
                                              >
                                                <Square className="h-2.5 w-2.5" />
                                                Stop
                                              </button>
                                            </>
                                          ) : (
                                            <button
                                              type="button"
                                              disabled={busy}
                                              onClick={() =>
                                                requestAction(c, "start")
                                              }
                                              className="flex h-6 items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 text-[10px] text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/25 cursor-pointer disabled:opacity-50"
                                            >
                                              <Play className="h-2.5 w-2.5" />
                                              Start
                                            </button>
                                          )
                                        )}
                                      </div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        ))}
                      </div>

                      {/* Right Column: Networks & Volumes/Bind Mounts */}
                      <div className="space-y-4">
                        {/* Bridge / Overlay Networks */}
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                            <Network className="h-3 w-3 text-ai" />
                            Networks ({topology.networks.length})
                          </div>
                          {topology.networks.length === 0 ? (
                            <div className="rounded border border-dashed bg-surface/60 px-2.5 py-2 font-mono text-[10px] text-muted">
                              No network metadata available.
                            </div>
                          ) : (
                            <div className="space-y-1.5">
                              {topology.networks.map((net) => {
                                const isHot =
                                  highlightSet.active &&
                                  highlightSet.networks.has(net.name);
                                const isDim = highlightSet.active && !isHot;
                                return (
                                  <button
                                    key={net.name}
                                    ref={(el) => {
                                      if (el) netRefs.current.set(net.name, el);
                                      else netRefs.current.delete(net.name);
                                    }}
                                    type="button"
                                    onMouseEnter={() =>
                                      setHoveredSafe({
                                        kind: "network",
                                        key: net.name,
                                      })
                                    }
                                    onMouseLeave={() => setHoveredSafe(null)}
                                    onClick={() =>
                                      setPinnedFocus((prev) =>
                                        prev?.kind === "network" &&
                                        prev.key === net.name
                                          ? null
                                          : { kind: "network", key: net.name }
                                      )
                                    }
                                    className={cn(
                                      "flex w-full items-center justify-between gap-2 rounded-md border bg-surface px-2.5 py-1.5 text-left font-mono text-[10px] transition-colors duration-75 cursor-pointer",
                                      isHot && "border-ai bg-ai/12 text-foreground",
                                      isDim && "opacity-35"
                                    )}
                                    title={`Shared bridge/network: ${net.name}`}
                                  >
                                    <span className="truncate">{net.name}</span>
                                    <span className="shrink-0 rounded bg-surface-elevated px-1 text-[9px] text-muted tabular-nums">
                                      {net.containerIds.length} peer
                                      {net.containerIds.length === 1 ? "" : "s"}
                                    </span>
                                  </button>
                                );
                              })}
                            </div>
                          )}
                        </div>

                        {/* Volumes & Bind Mounts */}
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted">
                            <HardDrive className="h-3 w-3 text-emerald-500" />
                            Volumes &amp; Binds ({topology.mounts.length})
                          </div>
                          {topology.mounts.length === 0 ? (
                            <div className="rounded border border-dashed bg-surface/60 px-2.5 py-2 font-mono text-[10px] text-muted">
                              {topology.anonCount > 0 && !showAnonVolumes
                                ? `${topology.anonCount} anonymous hash volume(s) hidden.`
                                : "Ephemeral containers (no persistent mounts)."}
                            </div>
                          ) : (
                            <div className="space-y-1.5">
                              {topology.mounts.map((m) => {
                                const isHot =
                                  highlightSet.active &&
                                  highlightSet.mounts.has(m.key);
                                const isDim = highlightSet.active && !isHot;
                                const isBind = m.kind === "bind";
                                return (
                                  <div
                                    key={m.key}
                                    ref={(el) => {
                                      if (el) mountRefs.current.set(m.key, el);
                                      else mountRefs.current.delete(m.key);
                                    }}
                                    onMouseEnter={() =>
                                      setHoveredSafe({ kind: "mount", key: m.key })
                                    }
                                    onMouseLeave={() => setHoveredSafe(null)}
                                    onClick={() =>
                                      setPinnedFocus((prev) =>
                                        prev?.kind === "mount" &&
                                        prev.key === m.key
                                          ? null
                                          : { kind: "mount", key: m.key }
                                      )
                                    }
                                    className={cn(
                                      "flex items-center justify-between gap-2 rounded-md border bg-surface px-2.5 py-1.5 font-mono text-[10px] transition-colors duration-75 cursor-pointer",
                                      isHot &&
                                        (isBind
                                          ? "border-amber-500 bg-amber-500/12"
                                          : "border-emerald-500 bg-emerald-500/12"),
                                      isDim && "opacity-35"
                                    )}
                                    title={`${m.kind}: ${m.source || m.label}`}
                                  >
                                    <div className="flex items-center gap-1.5 min-w-0">
                                      <Database
                                        className={cn(
                                          "h-3 w-3 shrink-0",
                                          isBind
                                            ? "text-amber-600 dark:text-amber-400"
                                            : "text-emerald-600 dark:text-emerald-400"
                                        )}
                                      />
                                      <span className="truncate">{m.label}</span>
                                    </div>
                                    <div className="flex items-center gap-1 shrink-0">
                                      <span className="rounded bg-surface-elevated px-1 text-[9px] uppercase text-muted">
                                        {m.kind}
                                      </span>
                                      {isBind && m.source.startsWith("/") && (
                                        <button
                                          type="button"
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            requestNavigate(
                                              session.session_id,
                                              m.source
                                            );
                                          }}
                                          className="rounded p-0.5 text-amber-600 dark:text-amber-400 hover:bg-surface-elevated cursor-pointer"
                                          title={`Open host bind path ${m.source} in Files`}
                                        >
                                          <FolderOpen className="h-3 w-3" />
                                        </button>
                                      )}
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </>
          ) : null}
        </div>

        {/* Right Side Panel: Container Logs Tailer */}
        {logPanel && (
          <div className="flex min-h-0 w-[42%] shrink-0 flex-col border-l bg-surface">
            <div className="flex items-center justify-between border-b px-3 py-2 text-xs">
              <div className="min-w-0">
                <div className="font-mono font-semibold truncate">
                  Logs: {logPanel.container.name}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() =>
                    setLogPanel((p) =>
                      p ? { ...p, following: !p.following } : null
                    )
                  }
                  className={cn(
                    "rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer",
                    logPanel.following
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400"
                      : "border-border text-muted"
                  )}
                >
                  {logPanel.following ? "● Follow" : "Follow"}
                </button>
                <button
                  type="button"
                  onClick={() => void fetchLogs(logPanel.container)}
                  className="rounded border px-1.5 py-0.5 text-[10px] text-muted hover:text-foreground cursor-pointer"
                >
                  Reload
                </button>
                <button
                  type="button"
                  onClick={() => setLogPanel(null)}
                  className="rounded p-0.5 text-muted hover:text-foreground cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
            <div className="border-b px-3 py-1.5">
              <input
                value={logPanel.filter}
                onChange={(e) =>
                  setLogPanel((p) =>
                    p ? { ...p, filter: e.target.value } : null
                  )
                }
                placeholder="Filter log lines (e.g. error, warn, 502)..."
                className="w-full rounded border bg-background px-2 py-1 font-mono text-[11px] outline-none focus:border-primary"
              />
            </div>
            <div className="flex-1 overflow-auto bg-background p-3 font-mono text-[11px] leading-relaxed select-text">
              {logPanel.loading && !logPanel.content ? (
                <div className="text-muted">Loading container logs...</div>
              ) : (
                logPanel.content
                  .split("\n")
                  .filter(
                    (line) =>
                      !logPanel.filter ||
                      line.toLowerCase().includes(logPanel.filter.toLowerCase())
                  )
                  .map((line, i) => {
                    const lower = line.toLowerCase();
                    return (
                      <div
                        key={i}
                        className={cn(
                          "whitespace-pre-wrap break-all",
                          (lower.includes("error") || lower.includes("fatal")) &&
                            "text-rose-700 dark:text-rose-400",
                          !lower.includes("error") &&
                            lower.includes("warn") &&
                            "text-amber-700 dark:text-amber-400"
                        )}
                      >
                        {line || "\u00A0"}
                      </div>
                    );
                  })
              )}
            </div>
          </div>
        )}
      </div>

      {/* Confirmation Modal (PROD / Stop) */}
      {confirmAction && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4"
          onClick={() => setConfirmAction(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md rounded-lg border bg-surface p-4 shadow-2xl text-xs space-y-3"
          >
            <div className="flex items-center gap-2 text-sm font-semibold">
              <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400" />
              <span className="capitalize">
                Confirm Docker {confirmAction.action}
              </span>
            </div>
            {session.environment === "prod" && (
              <div className="rounded border border-rose-500/45 bg-rose-500/15 px-3 py-2 text-[11px] text-rose-700 dark:text-rose-300">
                STRICT profile host (<strong>{session.host_alias}</strong>): changing
                container state affects live workloads.
              </div>
            )}
            <p className="text-muted">
              Run{" "}
              <code className="font-mono text-foreground">
                docker {confirmAction.action} {confirmAction.container.name}
              </code>
              ?
            </p>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                className="rounded border px-3 py-1.5 text-muted hover:text-foreground cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={Boolean(actionBusyId)}
                onClick={() =>
                  void executeAction(
                    confirmAction.container,
                    confirmAction.action
                  )
                }
                className="rounded bg-rose-600 px-3 py-1.5 font-semibold text-white hover:bg-rose-500 cursor-pointer disabled:opacity-50"
              >
                Confirm {confirmAction.action}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
