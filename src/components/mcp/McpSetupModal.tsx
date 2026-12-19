import { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Play,
  Radio,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Wifi,
  X,
} from "lucide-react";

import {
  pingMcpBridge,
  rotateMcpToken,
  triggerHitlDemo,
  type McpPingResult,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";

type IdePreset =
  | "antigravity"
  | "cursor"
  | "claude_code"
  | "claude_desktop"
  | "vscode";

const IDE_CONFIG_PATHS: Record<IdePreset, string> = {
  antigravity:
    "Antigravity MCP Servers settings (~/.gemini/antigravity/mcp_config.json)",
  cursor: "Cursor global or project config (~/.cursor/mcp.json or .cursor/mcp.json)",
  claude_code:
    "Run the CLI one-liner below in your terminal, or paste into project .mcp.json",
  claude_desktop:
    "Install wizssh-mcp.mcpb (one-click Desktop Extension from GitHub Releases / Official MCP Registry), or paste into claude_desktop_config.json",
  vscode: "VS Code workspace or user MCP config (.vscode/mcp.json)",
};

export function McpSetupModal() {
  const { showMcpModal, setShowMcpModal, mcpInfo, setMcpInfo, activeSessionId } =
    useWorkspaceStore();
  const [preset, setPreset] = useState<IdePreset>("claude_code");
  const [copied, setCopied] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [rotatedNotice, setRotatedNotice] = useState(false);
  const [pinging, setPinging] = useState(false);
  const [pingResult, setPingResult] = useState<McpPingResult | null>(null);

  if (!showMcpModal) return null;

  const url = mcpInfo?.url ?? "http://127.0.0.1:38471/mcp";
  const token = mcpInfo?.token ?? "<generated-on-desktop-startup>";
  const proxyBin = mcpInfo?.proxy_binary_path ?? "wizssh-mcp-proxy";
  const usesStdioProxy = preset === "claude_desktop";
  const proxyMissing = usesStdioProxy && mcpInfo !== null && !mcpInfo.proxy_exists;

  const handleRotateToken = async () => {
    const confirmed = window.confirm(
      "Rotate MCP Bearer token? Existing IDE MCP configurations will stop authenticating until updated with the new token."
    );
    if (!confirmed) return;
    setRotating(true);
    try {
      const updated = await rotateMcpToken();
      if (updated) {
        setMcpInfo(updated);
        setRotatedNotice(true);
        setPingResult(null);
        setTimeout(() => setRotatedNotice(false), 3000);
      }
    } finally {
      setRotating(false);
    }
  };

  const handlePing = async () => {
    setPinging(true);
    try {
      const res = await pingMcpBridge();
      setPingResult(res);
    } catch (err) {
      setPingResult({
        ok: false,
        port: mcpInfo?.port ?? 0,
        latency_ms: 0,
        protocol_version: null,
        server_name: null,
        tool_count: 0,
        proxy_exists: mcpInfo?.proxy_exists ?? false,
        proxy_binary_path: proxyBin,
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setPinging(false);
    }
  };

  const claudeCodeCli = `claude mcp add --transport http wizssh "${url}" --header "Authorization: Bearer ${token}"`;

  const stdioSnippet = JSON.stringify(
    {
      mcpServers: {
        wizssh: {
          command: proxyBin,
          env: {
            WIZSSH_MCP_URL: url,
            WIZSSH_MCP_TOKEN: token,
          },
        },
      },
    },
    null,
    2
  );

  const httpSnippet = JSON.stringify(
    {
      mcpServers: {
        wizssh: {
          url,
          headers: {
            Authorization: `Bearer ${token}`,
          },
        },
      },
    },
    null,
    2
  );

  const vscodeSnippet = JSON.stringify(
    {
      servers: {
        wizssh: {
          type: "http",
          url,
          headers: {
            Authorization: `Bearer ${token}`,
          },
        },
      },
    },
    null,
    2
  );

  const activeSnippet =
    preset === "vscode"
      ? vscodeSnippet
      : preset === "claude_desktop"
        ? stdioSnippet
        : httpSnippet;

  const copySnippet = async () => {
    try {
      await navigator.clipboard.writeText(activeSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // clipboard unavailable
    }
  };

  const copyCli = async () => {
    try {
      await navigator.clipboard.writeText(claudeCodeCli);
      setCopiedCli(true);
      setTimeout(() => setCopiedCli(false), 1800);
    } catch {
      // clipboard unavailable
    }
  };

  const runDryRunDemo = async () => {
    setShowMcpModal(false);
    try {
      await triggerHitlDemo(activeSessionId);
    } catch (err) {
      console.error("Failed to trigger HITL demo:", err);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4">
      <div className="w-full max-w-2xl rounded-lg border bg-surface shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Radio className="h-4 w-4 text-emerald-400" />
            <span>Local MCP Bridge Configuration (30s Setup)</span>
          </div>
          <button
            type="button"
            onClick={() => setShowMcpModal(false)}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-surface-elevated/50 px-3 py-2">
            <div className="flex items-center gap-2 min-w-0">
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
              <span className="truncate">
                Localhost-only (<code>127.0.0.1</code>) · Persistent Bearer token
                (Keychain)
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span className="font-mono text-[11px] text-emerald-400">
                {mcpInfo?.running ? `PORT ${mcpInfo.port}` : "STANDBY"}
              </span>
              <button
                type="button"
                disabled={pinging}
                onClick={() => void handlePing()}
                className="flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/20 cursor-pointer disabled:opacity-50"
                title="Perform a live JSON-RPC initialize + tools/list check against the local MCP bridge"
              >
                <Wifi className={cn("h-3 w-3", pinging && "animate-pulse")} />
                {pinging ? "Pinging..." : "Test / Ping MCP"}
              </button>
              <button
                type="button"
                disabled={rotating}
                onClick={() => void handleRotateToken()}
                className="flex items-center gap-1 rounded border bg-background px-2 py-0.5 text-[11px] text-muted hover:text-foreground cursor-pointer disabled:opacity-50"
                title="Generate a new persistent Bearer token (invalidates existing IDE configs)"
              >
                <RefreshCw
                  className={cn("h-3 w-3", rotating && "animate-spin")}
                />
                {rotatedNotice ? "Rotated!" : "Rotate Token"}
              </button>
            </div>
          </div>

          {pingResult && (
            <div
              className={cn(
                "flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-[11px]",
                pingResult.ok
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-300"
              )}
            >
              <div className="flex items-center gap-2 min-w-0">
                {pingResult.ok ? (
                  <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                )}
                <span className="font-mono truncate">
                  {pingResult.ok
                    ? `LIVE OK · ${pingResult.latency_ms}ms · ${pingResult.tool_count} tools · MCP ${pingResult.protocol_version ?? "?"}`
                    : `PING FAILED · ${pingResult.detail}`}
                </span>
              </div>
              <span
                className={cn(
                  "rounded border px-1.5 py-0.5 font-mono text-[10px]",
                  pingResult.proxy_exists
                    ? "border-emerald-500/30 text-emerald-300"
                    : "border-amber-500/30 text-amber-300"
                )}
                title={pingResult.proxy_binary_path}
              >
                {pingResult.proxy_exists
                  ? "stdio proxy ready"
                  : "stdio proxy missing"}
              </span>
            </div>
          )}

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                ["claude_code", "Claude Code"],
                ["cursor", "Cursor"],
                ["claude_desktop", "Claude Desktop"],
                ["vscode", "VS Code"],
                ["antigravity", "Antigravity"],
              ] as [IdePreset, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setPreset(id)}
                className={cn(
                  "rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer",
                  preset === id
                    ? "border-primary bg-primary/15 text-primary"
                    : "bg-background text-muted hover:text-foreground"
                )}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="rounded border bg-surface-elevated/30 px-2.5 py-1.5 text-[11px] text-muted">
            <span className="font-medium text-foreground">Where to apply:</span>{" "}
            {IDE_CONFIG_PATHS[preset]}
          </div>

          {preset === "claude_code" && (
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="flex items-center gap-1.5 font-medium text-foreground">
                  <Terminal className="h-3.5 w-3.5 text-primary" />
                  1-Click CLI Command
                </span>
                <button
                  type="button"
                  onClick={() => void copyCli()}
                  className="flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] hover:bg-surface-elevated cursor-pointer"
                >
                  {copiedCli ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" /> Copied CLI
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" /> Copy CLI
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-md border bg-background px-3 py-2 font-mono text-[11px] text-emerald-300 select-text">
                {claudeCodeCli}
              </pre>
            </div>
          )}

          {usesStdioProxy && mcpInfo && !proxyMissing && (
            <div className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-[11px] text-emerald-300">
              <Check className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
              <span className="truncate">
                Detected stdio proxy binary at{" "}
                <code className="font-mono text-emerald-200">{proxyBin}</code>
              </span>
            </div>
          )}

          {proxyMissing && (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-amber-400" />
              <span>
                The optional stdio proxy sidecar was not found at{" "}
                <code className="font-mono text-amber-200">{proxyBin}</code>.{" "}
                Build workspace binaries (`cargo build --workspace`) or use
                native HTTP transport (Antigravity, Cursor, Claude Code, VS Code).
              </span>
            </div>
          )}

          <pre className="max-h-56 overflow-auto rounded-md border bg-background p-3 font-mono text-[11px] text-foreground select-text">
            {activeSnippet}
          </pre>

          <p className="text-[11px] text-muted">
            Exposed resources:{" "}
            <code className="text-foreground">wizssh://sessions</code>,{" "}
            <code className="text-foreground">wizssh://active-context</code>,{" "}
            <code className="text-foreground">wizssh://pinned-context</code>,{" "}
            <code className="text-foreground">wizssh://policy/&#123;id&#125;</code>,{" "}
            <code className="text-foreground">wizssh://audit-log</code>.
          </p>
        </div>

        <div className="flex items-center justify-between gap-2 border-t bg-surface-elevated/40 px-4 py-2.5">
          <button
            type="button"
            onClick={() => void runDryRunDemo()}
            className="flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-400 hover:bg-amber-500/20 cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" />
            Test HITL & Secret Shield (Dry-Run)
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowMcpModal(false)}
              className="rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
            >
              Close
            </button>
            <button
              type="button"
              onClick={() => void copySnippet()}
              className="flex items-center gap-1.5 rounded-md bg-primary px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 cursor-pointer"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5" /> Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" /> Copy JSON Config
                </>
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
