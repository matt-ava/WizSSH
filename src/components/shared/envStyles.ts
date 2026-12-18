import type { EnvironmentTier } from "@/lib/tauri";

export const ENV_STYLES: Record<
  EnvironmentTier,
  {
    label: string;
    name: string;
    rank: number;
    summary: string;
    glow: string;
    tabTint: string;
    badge: string;
    dot: string;
    ring: string;
  }
> = {
  dev: {
    label: "OPEN",
    name: "Open",
    rank: 3,
    summary: "AI reads freely (Secret Shield ON) and proposes edits with confirmation.",
    glow: "bg-emerald-500",
    tabTint: "bg-emerald-500/[0.06]",
    badge: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 border-emerald-500/30",
    dot: "bg-emerald-500 dark:bg-emerald-400",
    ring: "border-emerald-500/40",
  },
  staging: {
    label: "SCOPED",
    name: "Scoped",
    rank: 2,
    summary: "AI reads approved folders only. Edits require Diff + Snapshot + Approval.",
    glow: "bg-amber-500",
    tabTint: "bg-amber-500/[0.06]",
    badge: "bg-amber-500/12 text-amber-700 dark:text-amber-400 border-amber-500/30",
    dot: "bg-amber-500 dark:bg-amber-400",
    ring: "border-amber-500/40",
  },
  prod: {
    label: "STRICT",
    name: "Strict (Read-Only)",
    rank: 1,
    summary: "AI strictly Read-Only. Edits and mutating actions locked until Break-Glass.",
    glow: "bg-rose-500",
    tabTint: "bg-rose-500/[0.07]",
    badge: "bg-rose-500/12 text-rose-700 dark:text-rose-400 border-rose-500/35",
    dot: "bg-rose-600 dark:bg-rose-500",
    ring: "border-rose-500/50",
  },
  locked: {
    label: "HUMAN-ONLY",
    name: "Human-Only",
    rank: 0,
    summary: "Completely hidden from MCP/AI. Manual SSH, SFTP & Terminal only.",
    glow: "bg-slate-500",
    tabTint: "bg-slate-500/[0.05]",
    badge: "bg-slate-500/12 text-slate-700 dark:text-slate-400 border-slate-500/30",
    dot: "bg-slate-500 dark:bg-slate-400",
    ring: "border-slate-500/40",
  },
};

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024)
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes < 1024 * 1024 * 1024 * 1024)
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  return `${(bytes / (1024 * 1024 * 1024 * 1024)).toFixed(2)} TB`;
}

export function formatMb(mb: number): string {
  return formatBytes(mb * 1024 * 1024);
}

export function formatCountdown(secs: number): string {
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}
