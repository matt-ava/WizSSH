import { useEffect, useRef, useState } from "react";
import { open as openFileDialog } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  FolderOpen,
  KeyRound,
  Loader2,
  Lock,
  Save,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from "lucide-react";

import {
  forgetKnownHost,
  getSavedHostSecret,
  isTauriRuntime,
  listAuditEvents,
  listSavedHosts,
  listSessions,
  saveHostProfile,
  sshConnect,
  type AuthMethod,
  type EnvironmentTier,
} from "@/lib/tauri";
import { cn } from "@/lib/utils";
import { useWorkspaceStore } from "@/stores/useWorkspaceStore";
import { ENV_STYLES } from "@/components/shared/envStyles";

const ENV_DESCRIPTIONS: Record<
  EnvironmentTier,
  { title: string; summary: string }
> = {
  dev: {
    title: "Open",
    summary: "AI reads freely (Secret Shield ON). Edits ask quick approval.",
  },
  staging: {
    title: "Scoped",
    summary: "AI reads approved folders. Edits show Diff + Snapshot + Approval.",
  },
  prod: {
    title: "Strict",
    summary: "AI strictly Read-Only. Edits locked until Break-Glass timer.",
  },
  locked: {
    title: "Human-Only",
    summary: "Hidden from AI/MCP completely. Manual SFTP & Terminal only.",
  },
};

export function ConnectDialog() {
  const {
    showConnectModal,
    connectPrefill,
    closeConnectModal,
    sessions,
    sshHosts,
    setSessions,
    upsertSession,
    setSavedHosts,
    setAuditEvents,
  } = useWorkspaceStore();

  const [alias, setAlias] = useState("");
  const [hostname, setHostname] = useState("");
  const [port, setPort] = useState("22");
  const [user, setUser] = useState("root");
  const [authKind, setAuthKind] = useState<
    "password" | "key_file" | "ssh_agent"
  >("key_file");
  const [password, setPassword] = useState("");
  const [keyPath, setKeyPath] = useState("");
  const [extraKeyPaths, setExtraKeyPaths] = useState<string[]>([]);
  const [identityAgent, setIdentityAgent] = useState("");
  const [identitiesOnly, setIdentitiesOnly] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [proxyJump, setProxyJump] = useState("");
  const [proxyCommand, setProxyCommand] = useState("");
  const [forwardAgent, setForwardAgent] = useState(false);
  const [env, setEnv] = useState<EnvironmentTier>("dev");
  const [extraReadText, setExtraReadText] = useState("");
  const [extraWriteText, setExtraWriteText] = useState("");
  const [showAdvancedScope, setShowAdvancedScope] = useState(false);
  const [saveProfile, setSaveProfile] = useState(true);
  const [saveSecretKeychain, setSaveSecretKeychain] = useState(false);
  const [keychainLoaded, setKeychainLoaded] = useState(false);
  const [quickMode, setQuickMode] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tofuFingerprint, setTofuFingerprint] = useState<string | null>(null);
  const [mitmAlert, setMitmAlert] = useState<{
    expected: string;
    actual: string;
  } | null>(null);
  const autoTriggeredRef = useRef<typeof connectPrefill>(null);
  const modalSeqRef = useRef(0);

  const parseLines = (text: string) =>
    text
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);

  const persistHostProfile = async () => {
    const finalAlias = alias.trim() || `${user.trim()}@${hostname.trim()}`;
    const secretToStore = saveSecretKeychain
      ? authKind === "password"
        ? password
        : authKind === "key_file"
          ? passphrase
          : null
      : null;

    await saveHostProfile(
      {
        id: "",
        alias: finalAlias,
        hostname: hostname.trim(),
        port: Number(port) || 22,
        user: user.trim(),
        auth_kind: authKind,
        key_path: authKind === "key_file" ? keyPath.trim() || null : null,
        identity_agent: identityAgent.trim() || null,
        proxy_jump: proxyJump.trim() || null,
        proxy_command: proxyCommand.trim() || null,
        forward_agent: forwardAgent,
        environment: env,
        has_saved_secret: Boolean(secretToStore),
        extra_read_paths: parseLines(extraReadText),
        extra_write_paths: parseLines(extraWriteText),
      },
      secretToStore
    );
    const updated = await listSavedHosts();
    setSavedHosts(updated);
  };

  const runConnect = async (
    acceptUnknownHostKey: boolean,
    overrides?: {
      alias?: string;
      hostname?: string;
      port?: number;
      user?: string;
      auth?: AuthMethod;
      environment?: EnvironmentTier;
      proxyJump?: string | null;
      proxyCommand?: string | null;
      forwardAgent?: boolean;
      extraReadPaths?: string[];
      extraWritePaths?: string[];
      saveAfter?: boolean;
    }
  ) => {
    const targetHostname = (overrides?.hostname ?? hostname).trim();
    const targetUser = (overrides?.user ?? user).trim();
    if (!targetHostname || !targetUser) {
      setError("Hostname and User are required.");
      return;
    }
    const reqSeq = ++modalSeqRef.current;
    setLoading(true);
    setError(null);
    setMitmAlert(null);
    if (acceptUnknownHostKey) {
      setTofuFingerprint(null);
    }
    try {
      const auth: AuthMethod =
        overrides?.auth ??
        (authKind === "password"
          ? { method: "password", password }
          : authKind === "key_file"
            ? {
                method: "key_file",
                path: keyPath,
                passphrase: passphrase.trim() ? passphrase : null,
                extra_paths: extraKeyPaths,
                identity_agent: identityAgent.trim() || null,
                identities_only: identitiesOnly,
              }
            : {
                method: "ssh_agent",
                identity_agent: identityAgent.trim() || null,
                identity_files: [
                  ...(keyPath.trim() ? [keyPath.trim()] : []),
                  ...extraKeyPaths,
                ],
                identities_only: identitiesOnly,
              });

      const finalAlias =
        (overrides?.alias ?? alias).trim() || `${targetUser}@${targetHostname}`;
      const extraRead = overrides?.extraReadPaths ?? parseLines(extraReadText);
      const extraWrite = overrides?.extraWritePaths ?? parseLines(extraWriteText);

      const res = await sshConnect({
        hostAlias: finalAlias,
        hostname: targetHostname,
        port: overrides?.port ?? (Number(port) || 22),
        user: targetUser,
        auth,
        environment: overrides?.environment ?? env,
        acceptUnknownHostKey,
        proxyJump:
          overrides?.proxyJump !== undefined
            ? overrides.proxyJump
            : proxyJump.trim() || null,
        proxyCommand:
          overrides?.proxyCommand !== undefined
            ? overrides.proxyCommand
            : proxyCommand.trim() || null,
        forwardAgent:
          overrides?.forwardAgent !== undefined
            ? overrides.forwardAgent
            : forwardAgent,
        extraReadPaths: extraRead,
        extraWritePaths: extraWrite,
      });

      if (modalSeqRef.current !== reqSeq) return;

      if (res.status === "connected") {
        setTofuFingerprint(null);
        const shouldSave =
          overrides?.saveAfter ?? (saveProfile || (quickMode && saveSecretKeychain));
        if (shouldSave) {
          await persistHostProfile();
        }
        upsertSession(res.session);
        closeConnectModal();
      } else if (res.status === "host_key_unknown") {
        setTofuFingerprint(res.fingerprint);
      } else if (res.status === "host_key_changed") {
        setTofuFingerprint(null);
        setMitmAlert({ expected: res.expected, actual: res.actual });
      }
    } catch (err) {
      if (modalSeqRef.current !== reqSeq) return;
      setError(String(err));
    } finally {
      if (modalSeqRef.current === reqSeq) {
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    const seq = ++modalSeqRef.current;
    if (!showConnectModal) {
      autoTriggeredRef.current = null;
      setQuickMode(false);
      setLoading(false);
      return;
    }
    setError(null);
    setTofuFingerprint(null);
    setMitmAlert(null);
    setKeychainLoaded(false);

    const isQuick = connectPrefill?.mode === "quick_connect";
    setQuickMode(isQuick);

    if (connectPrefill) {
      const pAlias = connectPrefill.alias ?? "";
      const pHostname = connectPrefill.hostname ?? "127.0.0.1";
      const pPort = connectPrefill.port ?? 22;
      const pUser = connectPrefill.user ?? "root";
      const pEnv = connectPrefill.inferred_env ?? "dev";
      const pAgent = connectPrefill.identity_agent ?? "";
      const pKeyFiles = connectPrefill.identity_files ?? [];
      const pKeyPath = connectPrefill.identity_file ?? pKeyFiles[0] ?? "";
      const pExtraKeys = pKeyFiles.filter((k) => k && k !== pKeyPath);
      const pIdentitiesOnly = Boolean(connectPrefill.identities_only);
      const agentExplicitlyConfigured =
        Boolean(pAgent.trim()) && pAgent.trim().toLowerCase() !== "none";
      const inferredKind =
        connectPrefill.auth_kind ??
        (connectPrefill.source === "docker-env"
          ? "password"
          : agentExplicitlyConfigured || !pKeyPath
            ? "ssh_agent"
            : "key_file");
      const pProxyJump = connectPrefill.proxy_jump ?? "";
      const sshCfgMatch = sshHosts.find(
        (h) =>
          (pAlias && h.alias.toLowerCase() === pAlias.toLowerCase()) ||
          h.hostname.toLowerCase() === pHostname.toLowerCase()
      );
      const pProxyCommand =
        connectPrefill.proxy_command ?? sshCfgMatch?.proxy_command ?? "";
      const pForwardAgent = Boolean(
        connectPrefill.forward_agent || sshCfgMatch?.forward_agent
      );
      const rp = connectPrefill.extra_read_paths ?? [];
      const wp = connectPrefill.extra_write_paths ?? [];

      setAlias(pAlias);
      setHostname(pHostname);
      setPort(String(pPort));
      setUser(pUser);
      setEnv(pEnv);
      setAuthKind(inferredKind);
      setKeyPath(pKeyPath);
      setExtraKeyPaths(pExtraKeys);
      setIdentityAgent(pAgent);
      setIdentitiesOnly(pIdentitiesOnly);
      setProxyJump(pProxyJump);
      setProxyCommand(pProxyCommand);
      setForwardAgent(pForwardAgent);
      setSaveProfile(!isQuick);
      setSaveSecretKeychain(Boolean(connectPrefill.has_saved_secret));
      setExtraReadText(rp.join("\n"));
      setExtraWriteText(wp.join("\n"));
      setShowAdvancedScope(rp.length > 0 || wp.length > 0);

      const shouldAutoAttempt =
        isQuick && autoTriggeredRef.current !== connectPrefill;
      if (isQuick) {
        autoTriggeredRef.current = connectPrefill;
      }

      if (connectPrefill.has_saved_secret && pAlias) {
        setPassword("");
        setPassphrase("");
        void getSavedHostSecret(pAlias).then((sec) => {
          if (modalSeqRef.current !== seq) return;
          if (sec) {
            if (inferredKind === "password") setPassword(sec);
            else if (inferredKind === "key_file") setPassphrase(sec);
            setKeychainLoaded(true);
            if (shouldAutoAttempt) {
              const auth: AuthMethod =
                inferredKind === "password"
                  ? { method: "password", password: sec }
                  : inferredKind === "key_file"
                    ? {
                        method: "key_file",
                        path: pKeyPath,
                        passphrase: sec,
                        extra_paths: pExtraKeys,
                        identity_agent: pAgent.trim() || null,
                        identities_only: pIdentitiesOnly,
                      }
                    : {
                        method: "ssh_agent",
                        identity_agent: pAgent.trim() || null,
                        identity_files: pKeyFiles,
                        identities_only: pIdentitiesOnly,
                      };
              void runConnect(false, {
                alias: pAlias,
                hostname: pHostname,
                port: pPort,
                user: pUser,
                auth,
                environment: pEnv,
                proxyJump: pProxyJump.trim() || null,
                proxyCommand: pProxyCommand.trim() || null,
                forwardAgent: pForwardAgent,
                extraReadPaths: rp,
                extraWritePaths: wp,
                saveAfter: false,
              });
            }
          }
        });
      } else {
        setPassword(
          connectPrefill.source === "docker-env"
            ? pPort === 2223
              ? "sftppass"
              : "devpass"
            : ""
        );
        setPassphrase("");

        if (
          shouldAutoAttempt &&
          (inferredKind === "ssh_agent" || inferredKind === "key_file")
        ) {
          const auth: AuthMethod =
            inferredKind === "ssh_agent"
              ? {
                  method: "ssh_agent",
                  identity_agent: pAgent.trim() || null,
                  identity_files: pKeyFiles,
                  identities_only: pIdentitiesOnly,
                }
              : {
                  method: "key_file",
                  path: pKeyPath,
                  passphrase: null,
                  extra_paths: pExtraKeys,
                  identity_agent: pAgent.trim() || null,
                  identities_only: pIdentitiesOnly,
                };
          void runConnect(false, {
            alias: pAlias,
            hostname: pHostname,
            port: pPort,
            user: pUser,
            auth,
            environment: pEnv,
            proxyJump: pProxyJump.trim() || null,
            proxyCommand: pProxyCommand.trim() || null,
            forwardAgent: pForwardAgent,
            extraReadPaths: rp,
            extraWritePaths: wp,
            saveAfter: false,
          });
        }
      }
    } else {
      setAlias("");
      setHostname("");
      setPort("22");
      setUser("root");
      setEnv("dev");
      setAuthKind("key_file");
      setPassword("");
      setKeyPath("");
      setExtraKeyPaths([]);
      setIdentityAgent("");
      setIdentitiesOnly(false);
      setPassphrase("");
      setProxyJump("");
      setProxyCommand("");
      setForwardAgent(false);
      setExtraReadText("");
      setExtraWriteText("");
      setShowAdvancedScope(false);
      setSaveProfile(true);
      setSaveSecretKeychain(false);
    }
  }, [showConnectModal, connectPrefill]);

  if (!showConnectModal) return null;

  const browseKeyFile = async () => {
    if (!isTauriRuntime()) return;
    const picked = await openFileDialog({
      multiple: false,
      title: "Select SSH Private Key",
    });
    if (typeof picked === "string") {
      setKeyPath(picked);
    }
  };

  const handleSaveOnly = async () => {
    if (!hostname.trim() || !user.trim()) {
      setError("Hostname and User are required.");
      return;
    }
    const finalAlias = alias.trim() || `${user.trim()}@${hostname.trim()}`;
    const openMatch = sessions.find((s) => s.host_alias === finalAlias);
    if (
      openMatch &&
      ENV_STYLES[env].rank > ENV_STYLES[openMatch.environment].rank
    ) {
      const ok = window.confirm(
        `Raise AI permissions on open session "${finalAlias}" from ${ENV_STYLES[openMatch.environment].name} to ${ENV_STYLES[env].name}? This change takes effect immediately and is recorded in the Audit Trail.`
      );
      if (!ok) return;
    }
    setLoading(true);
    setError(null);
    try {
      await persistHostProfile();
      if (openMatch) {
        const [freshSessions, freshAudit] = await Promise.all([
          listSessions(),
          listAuditEvents(200),
        ]);
        setSessions(freshSessions);
        setAuditEvents(freshAudit);
      }
      closeConnectModal();
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  };

  const attemptConnect = (acceptUnknownHostKey: boolean) =>
    runConnect(acceptUnknownHostKey);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4">
      <div
        className={cn(
          "flex max-h-[90vh] w-full flex-col rounded-lg border bg-surface shadow-2xl overflow-hidden",
          quickMode ? "max-w-md" : "max-w-lg"
        )}
      >
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold min-w-0">
            <Server className="h-4 w-4 shrink-0 text-primary" />
            <span className="truncate">
              {quickMode
                ? `Connect to ${alias || hostname}`
                : connectPrefill?.mode === "edit"
                  ? `Edit Host · ${alias || hostname}`
                  : "Register & Connect SSH Host"}
            </span>
            {quickMode && (
              <span
                className={cn(
                  "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase shrink-0",
                  ENV_STYLES[env].badge
                )}
              >
                {ENV_STYLES[env].label}
              </span>
            )}
          </div>
          <button
            type="button"
            onClick={closeConnectModal}
            className="rounded p-1 text-muted hover:bg-surface-elevated hover:text-foreground cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3.5 text-xs">
          {connectPrefill?.mcp_notice && (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
              <div className="space-y-0.5">
                <div className="font-semibold text-amber-300">
                  MCP Agent Requested Connection (Human Auth Required)
                </div>
                <div className="text-amber-200/90">{connectPrefill.mcp_notice}</div>
                <div className="text-[10px] text-amber-300/80">
                  Credentials and host-key trust stay strictly local and are never exposed to the AI agent.
                </div>
              </div>
            </div>
          )}

          {quickMode ? (
            <>
              <div className="rounded-md border bg-surface-elevated/40 px-3 py-2 font-mono text-[11px] space-y-0.5">
                <div className="text-foreground">
                  {user}@{hostname}:{port}
                </div>
                {proxyJump.trim() && (
                  <div className="text-[10px] text-muted">
                    via ProxyJump: {proxyJump}
                  </div>
                )}
                <div className="text-[10px] text-muted">
                  Auth:{" "}
                  {authKind === "password"
                    ? "Password"
                    : authKind === "key_file"
                      ? `Key (${keyPath || "none"})`
                      : "OS SSH Agent"}
                </div>
              </div>

              {loading && !tofuFingerprint && !mitmAlert && !error && (
                <div className="flex items-center justify-center gap-2 py-4 text-xs text-muted">
                  <Loader2 className="h-4 w-4 animate-spin text-primary" />
                  <span>Connecting to {alias || hostname}...</span>
                </div>
              )}

              {authKind === "password" &&
                !(loading && !tofuFingerprint && !mitmAlert && !error) && (
                  <div className="space-y-2">
                    <label className="block space-y-1">
                      <span className="flex items-center justify-between text-muted">
                        <span>SSH Password for {user}</span>
                        {keychainLoaded && (
                          <span className="text-[10px] text-emerald-400">
                            Loaded from OS Keychain
                          </span>
                        )}
                      </span>
                      <input
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") void attemptConnect(false);
                        }}
                        placeholder="Enter password..."
                        autoFocus
                        className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                      />
                    </label>
                    <label className="flex items-center gap-2 text-[11px] text-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={saveSecretKeychain}
                        onChange={(e) => setSaveSecretKeychain(e.target.checked)}
                      />
                      <span>Remember password in OS Keychain</span>
                    </label>
                  </div>
                )}

              {authKind === "key_file" &&
                !loading &&
                (error || !keychainLoaded) &&
                !tofuFingerprint &&
                !mitmAlert && (
                  <div className="space-y-2">
                    <label className="block space-y-1">
                      <span className="text-muted">
                        Key Passphrase (if encrypted)
                      </span>
                      <input
                        type="password"
                        value={passphrase}
                        onChange={(e) => setPassphrase(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") void attemptConnect(false);
                        }}
                        placeholder="Enter key passphrase..."
                        autoFocus
                        className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                      />
                    </label>
                    <label className="flex items-center gap-2 text-[11px] text-muted cursor-pointer">
                      <input
                        type="checkbox"
                        checked={saveSecretKeychain}
                        onChange={(e) => setSaveSecretKeychain(e.target.checked)}
                      />
                      <span>Remember passphrase in OS Keychain</span>
                    </label>
                  </div>
                )}
            </>
          ) : (
            <>
              {/* Step 1: Server Identity */}
          <div className="grid grid-cols-[1fr_74px_104px] gap-2">
            <label className="space-y-1">
              <span className="text-muted">Host Alias</span>
              <input
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder="prod-web-01"
                className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
              />
            </label>
            <label className="space-y-1">
              <span className="text-muted">Port</span>
              <input
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary tabular-nums"
              />
            </label>
            <label className="space-y-1">
              <span className="text-muted">User</span>
              <input
                value={user}
                onChange={(e) => setUser(e.target.value)}
                className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
              />
            </label>
          </div>

          <label className="block space-y-1">
            <span className="text-muted">Hostname / IP Address</span>
            <input
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="192.168.1.50 or server.example.com"
              className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-muted">
              ProxyJump / Bastion{" "}
              <span className="opacity-70">(optional, e.g. bastion or user@jump:22)</span>
            </span>
            <input
              value={proxyJump}
              onChange={(e) => setProxyJump(e.target.value)}
              placeholder="bastion-eu or ops@jump.example.com:22"
              className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-muted">
              ProxyCommand{" "}
              <span className="opacity-70">(optional, e.g. cloudflared access ssh --hostname %h or AWS SSM)</span>
            </span>
            <input
              value={proxyCommand}
              onChange={(e) => setProxyCommand(e.target.value)}
              placeholder="cloudflared access ssh --hostname %h"
              className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
            />
          </label>

          <label className="flex items-center gap-2 text-[11px] text-muted cursor-pointer select-none">
            <input
              type="checkbox"
              checked={forwardAgent}
              onChange={(e) => setForwardAgent(e.target.checked)}
              className="rounded border-border accent-primary"
            />
            <span>
              Forward local SSH Agent (<code>ForwardAgent</code>) — human PTY
              terminal only (never exposed to AI/MCP)
            </span>
          </label>

          {/* Step 2: AI Access Profile Selection */}
          <div className="space-y-1.5">
            <span className="text-muted block">
              AI Access Profile (controls what MCP agents can do; switchable anytime)
            </span>
            <div className="grid grid-cols-2 gap-1.5">
              {(["dev", "staging", "prod", "locked"] as EnvironmentTier[]).map(
                (tier) => {
                  const st = ENV_STYLES[tier];
                  const desc = ENV_DESCRIPTIONS[tier];
                  const selected = env === tier;
                  return (
                    <button
                      key={tier}
                      type="button"
                      onClick={() => setEnv(tier)}
                      className={cn(
                        "flex flex-col rounded-md border p-2 text-left transition-colors cursor-pointer",
                        selected
                          ? cn(st.badge, "ring-1 ring-inset")
                          : "border-border bg-background text-muted hover:text-foreground"
                      )}
                    >
                      <span className="flex items-center gap-1.5 font-semibold text-[11px]">
                        <span className={cn("h-2 w-2 rounded-full", st.dot)} />
                        {desc.title} ({st.label})
                      </span>
                      <span className="mt-0.5 text-[10px] leading-snug opacity-85">
                        {desc.summary}
                      </span>
                    </button>
                  );
                }
              )}
            </div>
          </div>

          {/* Optional Per-Host AI Folder Overrides */}
          {env !== "locked" && (
            <div className="rounded-md border bg-surface-elevated/25">
              <button
                type="button"
                onClick={() => setShowAdvancedScope(!showAdvancedScope)}
                className="flex w-full items-center justify-between px-3 py-2 text-[11px] font-medium text-muted hover:text-foreground cursor-pointer"
              >
                <span className="flex items-center gap-1.5">
                  {showAdvancedScope ? (
                    <ChevronDown className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5" />
                  )}
                  Host-Specific AI Folders (optional override)
                </span>
                <span className="font-mono text-[10px]">
                  {parseLines(extraReadText).length +
                    parseLines(extraWriteText).length}{" "}
                  custom
                </span>
              </button>
              {showAdvancedScope && (
                <div className="grid grid-cols-2 gap-2 border-t p-2.5">
                  <label className="space-y-1">
                    <span className="text-[10px] text-muted">
                      Extra Read Folders (1 per line)
                    </span>
                    <textarea
                      rows={3}
                      value={extraReadText}
                      onChange={(e) => setExtraReadText(e.target.value)}
                      placeholder={"/docker-data\n/srv/myapp"}
                      className="w-full rounded border bg-background p-1.5 font-mono text-[11px] outline-none focus:border-primary"
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[10px] text-primary">
                      Extra Write Folders (HITL Diff)
                    </span>
                    <textarea
                      rows={3}
                      value={extraWriteText}
                      onChange={(e) => setExtraWriteText(e.target.value)}
                      placeholder={"/docker-data"}
                      className="w-full rounded border bg-background p-1.5 font-mono text-[11px] outline-none focus:border-primary"
                    />
                  </label>
                  <p className="col-span-2 text-[10px] text-muted">
                    Plain folder paths like <code>/docker-data</code>{" "}
                    automatically include all subfolders. Secret Shield (
                    <code>.env</code>, <code>*.key</code>) always stays blocked.
                  </p>
                </div>
              )}
            </div>
          )}

          {/* Step 3: Authentication */}
          <div className="space-y-2">
            <span className="text-muted block">Authentication</span>
            <div className="grid grid-cols-3 gap-1.5">
              <button
                type="button"
                onClick={() => setAuthKind("password")}
                className={cn(
                  "flex items-center justify-center gap-1 rounded-md border py-1.5 text-xs font-medium cursor-pointer",
                  authKind === "password"
                    ? "border-primary bg-primary/15 text-primary"
                    : "bg-background text-muted"
                )}
              >
                <Lock className="h-3.5 w-3.5" /> Password
              </button>
              <button
                type="button"
                onClick={() => setAuthKind("key_file")}
                className={cn(
                  "flex items-center justify-center gap-1 rounded-md border py-1.5 text-xs font-medium cursor-pointer",
                  authKind === "key_file"
                    ? "border-primary bg-primary/15 text-primary"
                    : "bg-background text-muted"
                )}
              >
                <KeyRound className="h-3.5 w-3.5" /> Key File
              </button>
              <button
                type="button"
                onClick={() => setAuthKind("ssh_agent")}
                className={cn(
                  "flex items-center justify-center gap-1 rounded-md border py-1.5 text-xs font-medium cursor-pointer",
                  authKind === "ssh_agent"
                    ? "border-primary bg-primary/15 text-primary"
                    : "bg-background text-muted"
                )}
              >
                <ShieldCheck className="h-3.5 w-3.5" /> SSH Agent
              </button>
            </div>

            {authKind === "password" && (
              <label className="block space-y-1">
                <span className="flex items-center justify-between text-muted">
                  <span>Password</span>
                  {keychainLoaded && (
                    <span className="text-[10px] text-emerald-400">
                      Loaded from OS Keychain
                    </span>
                  )}
                </span>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void attemptConnect(false);
                  }}
                  className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                />
              </label>
            )}

            {authKind === "key_file" && (
              <div className="space-y-2">
                <div className="flex gap-1.5">
                  <input
                    value={keyPath}
                    onChange={(e) => setKeyPath(e.target.value)}
                    placeholder="C:\Users\you\.ssh\id_ed25519"
                    className="flex-1 rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                  />
                  <button
                    type="button"
                    onClick={() => void browseKeyFile()}
                    className="flex items-center gap-1 rounded-md border bg-surface-elevated px-2.5 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                  </button>
                </div>
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Key passphrase (optional)"
                  className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                />
                {keyPath.trim().toLowerCase().endsWith(".ppk") && (
                  <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-300">
                    PuTTY <code>.ppk</code> keys are not supported directly.
                    Export the key to OpenSSH format in PuTTYgen (Conversions →
                    Export OpenSSH key).
                  </div>
                )}
              </div>
            )}

            {authKind === "ssh_agent" && (
              <div className="space-y-2">
                <label className="block space-y-1">
                  <span className="text-muted">
                    IdentityAgent Socket / Named Pipe{" "}
                    <span className="opacity-70">(optional — auto-detects 1Password / OS agent)</span>
                  </span>
                  <input
                    value={identityAgent}
                    onChange={(e) => setIdentityAgent(e.target.value)}
                    placeholder="~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
                    className="w-full rounded-md border bg-background px-2.5 py-1.5 font-mono text-xs outline-none focus:border-primary"
                  />
                </label>
                <div className="rounded-md border bg-surface-elevated/40 p-2 text-[11px] text-muted">
                  Leave empty to use Windows OpenSSH/1Password Agent (<code>openssh-ssh-agent</code>),
                  Unix <code>$SSH_AUTH_SOCK</code>, or auto-detected 1Password socket.
                </div>
              </div>
            )}
          </div>

          {/* Save Host Profile + OS Keychain */}
          <div className="space-y-1.5 rounded-md border bg-surface-elevated/30 p-2.5">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={saveProfile}
                onChange={(e) => setSaveProfile(e.target.checked)}
              />
              <span>Save host in Saved Hosts inventory</span>
            </label>
            {saveProfile && authKind !== "ssh_agent" && (
              <label className="flex items-center gap-2 pl-5 text-muted cursor-pointer">
                <input
                  type="checkbox"
                  checked={saveSecretKeychain}
                  onChange={(e) => setSaveSecretKeychain(e.target.checked)}
                />
                <span>
                  Store {authKind === "password" ? "password" : "passphrase"} in
                  OS Keychain
                </span>
              </label>
            )}
          </div>
          </>
          )}

          {tofuFingerprint && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 space-y-2">
              <div className="flex items-center gap-1.5 font-semibold text-amber-400">
                <AlertTriangle className="h-4 w-4" />
                <span>First Connection — Verify Server Fingerprint</span>
              </div>
              <p className="text-[11px] text-amber-200/90">
                This is normal the first time you connect to a server. Confirm
                the fingerprint below matches your VPS provider dashboard.
              </p>
              <div className="rounded bg-background p-2 font-mono text-[11px] break-all text-foreground select-text">
                {tofuFingerprint}
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={() => void attemptConnect(true)}
                className="w-full rounded-md bg-amber-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-amber-400 cursor-pointer"
              >
                Trust Fingerprint &amp; Connect
              </button>
            </div>
          )}

          {mitmAlert && (
            <div className="rounded-md border border-rose-500/60 bg-rose-500/15 p-3 space-y-2 text-rose-300">
              <div className="flex items-center gap-1.5 font-semibold text-rose-400">
                <ShieldAlert className="h-4 w-4" />
                <span>POTENTIAL MITM ATTACK — HOST KEY CHANGED</span>
              </div>
              <p className="text-[11px] text-rose-200/90">
                The server&apos;s SSH key does not match what was previously
                saved. This happens if the server OS was reinstalled or an IP
                was reassigned — otherwise it could indicate interception.
              </p>
              <p className="text-[11px]">
                Expected: <span className="font-mono">{mitmAlert.expected}</span>
              </p>
              <p className="text-[11px]">
                Received: <span className="font-mono">{mitmAlert.actual}</span>
              </p>
              <button
                type="button"
                disabled={loading}
                onClick={() => {
                  void (async () => {
                    await forgetKnownHost(
                      hostname.trim(),
                      Number(port) || 22
                    );
                    setMitmAlert(null);
                    await attemptConnect(false);
                  })();
                }}
                className="w-full rounded-md border border-rose-400/50 bg-rose-600/30 px-3 py-1.5 text-xs font-medium text-rose-100 hover:bg-rose-600/50 cursor-pointer disabled:opacity-50"
              >
                I Reinstalled This Server — Forget Old Key &amp; Reconnect
              </button>
            </div>
          )}

          {error && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-2.5 text-rose-400 font-mono text-[11px] break-words">
              {error}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t bg-surface-elevated/40 px-4 py-2.5">
          {quickMode ? (
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setQuickMode(false);
                setSaveProfile(true);
              }}
              className="flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" /> Edit Host
            </button>
          ) : (
            <button
              type="button"
              disabled={loading}
              onClick={() => void handleSaveOnly()}
              className="flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
            >
              <Save className="h-3.5 w-3.5" /> Save Only
            </button>
          )}

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={closeConnectModal}
              className="rounded-md border px-3 py-1.5 text-xs text-muted hover:text-foreground cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={loading || Boolean(tofuFingerprint)}
              onClick={() => void attemptConnect(false)}
              className="flex items-center gap-1.5 rounded-md bg-primary px-3.5 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              {loading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              <span>
                {quickMode
                  ? "Connect"
                  : saveProfile
                    ? "Save & Connect"
                    : "Connect"}
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
