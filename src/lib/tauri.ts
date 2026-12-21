import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { openUrl } from "@tauri-apps/plugin-opener";

export type EnvironmentTier = "dev" | "staging" | "prod" | "locked";

export type AutoApproveScope = "files_only" | "files_and_commands" | "full_dev";

export type PathAccessVerdict =
  | "secret_blocked"
  | "out_of_scope"
  | "read_only"
  | "read_write";

export type CommandRiskTier = "auto_allow" | "require_hitl" | "hard_block";

export interface PathScope {
  read_paths: string[];
  write_paths: string[];
  deny_paths: string[];
}

export interface CommandPolicy {
  auto_allow: string[];
  require_hitl: string[];
  hard_block: string[];
  fast_auto_approve_allow?: string[];
}

export interface PolicyProfile {
  id: string;
  name: string;
  environment: EnvironmentTier;
  description: string;
  mcp_visible: boolean;
  allow_ai_writes: boolean;
  require_break_glass_for_writes: boolean;
  require_diff_on_write: boolean;
  auto_approve_commands?: boolean;
  auto_snapshot_on_write: boolean;
  paths: PathScope;
  commands: CommandPolicy;
}

export interface AppInfo {
  name: string;
  version: string;
  platform: string;
  arch: string;
  license: string;
  mcp_status: string;
}

export interface McpServerInfo {
  url: string;
  port: number;
  token: string;
  running: boolean;
  proxy_binary_path: string;
  proxy_exists: boolean;
}

export interface McpPingResult {
  ok: boolean;
  port: number;
  latency_ms: number;
  protocol_version: string | null;
  server_name: string | null;
  tool_count: number;
  proxy_exists: boolean;
  proxy_binary_path: string;
  detail: string;
}

export interface PolicyImportSummary {
  imported_ids: string[];
  count: number;
  warnings: string[];
}

export interface OpenConnectDialogEvent {
  alias: string;
  hostname: string;
  port: number;
  user: string;
  auth_kind: "password" | "key_file" | "ssh_agent";
  key_path: string | null;
  identity_agent?: string | null;
  proxy_jump: string | null;
  proxy_command?: string | null;
  forward_agent?: boolean;
  environment: EnvironmentTier;
  has_saved_secret: boolean;
  extra_read_paths: string[];
  extra_write_paths: string[];
  failure_kind: string;
  notice: string;
}

export interface SavedHostProfile {
  id: string;
  alias: string;
  hostname: string;
  port: number;
  user: string;
  auth_kind: "password" | "key_file" | "ssh_agent";
  key_path: string | null;
  identity_agent?: string | null;
  proxy_jump?: string | null;
  proxy_command?: string | null;
  forward_agent?: boolean;
  environment: EnvironmentTier;
  has_saved_secret: boolean;
  extra_read_paths: string[];
  extra_write_paths: string[];
}

export interface FolderBookmark {
  id: string;
  host_alias: string;
  label: string;
  remote_path: string;
}

export interface TransferProgressEvent {
  id: string;
  direction: "upload" | "download";
  filename: string;
  transferred: number;
  total: number;
  done: boolean;
}

export interface SshHostConfig {
  alias: string;
  hostname: string;
  port: number;
  user: string;
  identity_file: string | null;
  identity_files?: string[];
  identity_agent?: string | null;
  identities_only?: boolean;
  proxy_jump: string | null;
  proxy_command?: string | null;
  forward_agent: boolean;
  inferred_env: EnvironmentTier;
  is_git_host: boolean;
  source: string;
}

export type AuthMethod =
  | { method: "password"; password: string }
  | {
      method: "key_file";
      path: string;
      passphrase: string | null;
      extra_paths?: string[];
      identity_agent?: string | null;
      identities_only?: boolean;
    }
  | {
      method: "ssh_agent";
      identity_agent?: string | null;
      identity_files?: string[];
      identities_only?: boolean;
    };

export interface SessionSummary {
  session_id: string;
  host_alias: string;
  hostname: string;
  port: number;
  user: string;
  proxy_jump?: string | null;
  proxy_command?: string | null;
  forward_agent?: boolean;
  disconnected?: boolean;
  environment: EnvironmentTier;
  base_environment?: EnvironmentTier;
  policy_id: string;
  extra_read_paths: string[];
  extra_write_paths: string[];
  sftp_only: boolean;
  cwd: string;
  selected_path: string | null;
  pinned_paths: string[];
  break_glass_remaining_secs: number | null;
  break_glass_expires_at: string | null;
  auto_approve_active?: boolean;
  auto_approve_scope?: AutoApproveScope | null;
  auto_approve_remaining_secs?: number | null;
  auto_approve_expires_at?: string | null;
  sudo_remaining_secs: number | null;
  sudo_expires_at: string | null;
  connected_at: string;
}

export interface SafeFileRead {
  content: string;
  truncated: boolean;
  total_bytes: number;
  is_binary: boolean;
  sha256: string;
  had_invalid_utf8: boolean;
}

export type ConnectResponse =
  | { status: "connected"; session: SessionSummary }
  | { status: "host_key_unknown"; fingerprint: string }
  | { status: "host_key_changed"; expected: string; actual: string };

export interface RemoteDirEntry {
  name: string;
  path: string;
  is_dir: boolean;
  is_symlink: boolean;
  is_broken_symlink?: boolean;
  symlink_target: string | null;
  size: number;
  mode_octal: string;
  mode_rwx: string;
  uid: number | null;
  gid: number | null;
  mtime: number | null;
}

export interface DiffLine {
  kind: "equal" | "insert" | "delete";
  old_line: number | null;
  new_line: number | null;
  content: string;
}

export interface DiffPreview {
  lines: DiffLine[];
  added: number;
  removed: number;
  unchanged: number;
}

export interface ValidationHookSuggestion {
  id: string;
  label: string;
  command: string;
  use_sudo: boolean;
}

export interface SaveFileResponse {
  snapshot_id: string | null;
  validation_hooks: ValidationHookSuggestion[];
  new_sha256: string;
}

export interface FileSnapshot {
  id: string;
  host_alias: string;
  remote_path: string;
  sha256: string;
  size_bytes: number;
  actor: string;
  created_at: string;
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  exit_code: number;
  duration_ms: number;
}

export interface ServerVitals {
  load_avg: string;
  mem_used_mb: number;
  mem_total_mb: number;
  disk_root_pct: string;
  uptime: string;
}

export interface ContextAction {
  id: string;
  label: string;
  command_preview: string;
  risk: string;
  use_sudo: boolean;
}

export type ActorOrigin =
  | { kind: "human" }
  | { kind: "mcp_client"; client_name: string };

export interface AuditEvent {
  id: string;
  timestamp: string;
  session_id: string;
  host_alias: string;
  environment: EnvironmentTier;
  actor: ActorOrigin;
  action: string;
  target: string | null;
  decision: string;
  exit_code: number | null;
  summary: string | null;
  prev_hash?: string | null;
  event_hash?: string | null;
}

export type AuditExportFormat = "csv" | "jsonl" | "md" | "sh";

export interface AuditQueryFilter {
  from_iso?: string | null;
  to_iso?: string | null;
  host_alias?: string | null;
  environment?: string | null;
  actor_kind?: string | null;
  decision_group?: string | null;
  action?: string | null;
  search?: string | null;
  limit?: number | null;
}

export interface AuditStats {
  total_matched: number;
  total_all: number;
  ai_events: number;
  human_events: number;
  blocked_or_rejected: number;
  prod_events: number;
}

export interface AuditQueryResult {
  events: AuditEvent[];
  stats: AuditStats;
  distinct_hosts: string[];
}

export interface AuditIntegrityReport {
  total_events: number;
  hashed_events: number;
  legacy_unhashed: number;
  valid: boolean;
  first_broken_id: string | null;
  message: string;
}

export type ApprovalPayload =
  | {
      kind: "file_write";
      path: string;
      original_content: string;
      proposed_content: string;
      use_sudo: boolean;
    }
  | {
      kind: "command_exec";
      command: string;
      cwd: string;
      use_sudo: boolean;
      risk: CommandRiskTier;
      env?: [string, string][];
      auto_approve_bypass_reason?: string | null;
      suggested_allow_rule?: string | null;
    };

export interface ApprovalRequest {
  id: string;
  session_id: string;
  host_alias: string;
  environment: EnvironmentTier;
  client_name: string;
  reason: string;
  payload: ApprovalPayload;
  created_at: string;
}

export interface HitlPromptEvent {
  request: ApprovalRequest;
  diff: DiffPreview | null;
}

export type ApprovalDecision =
  | { status: "approved" }
  | { status: "approved_with_edits"; modified_value: string }
  | { status: "rejected"; reason: string }
  | { status: "timed_out" };

export interface AiActivityEvent {
  kind: string;
  session_id: string;
  target: string;
  detail: string;
  timestamp: string;
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function openFeedbackIssue(appInfo: AppInfo | null): Promise<void> {
  const version = appInfo?.version ?? "unknown";
  const os = appInfo ? `${appInfo.platform} (${appInfo.arch})` : "unknown";
  const params = new URLSearchParams({
    template: "bug_report.md",
    body: `**WizSSH Version:** v${version}\n**OS / Arch:** ${os}\n\n### What happened / SSH setup feedback\n\n`,
  });
  const url = `https://github.com/matt-ava/WizSSH/issues/new?${params.toString()}`;
  if (isTauriRuntime()) {
    await openUrl(url);
  } else {
    window.open(url, "_blank", "noopener,noreferrer");
  }
}

export async function getAppInfo(): Promise<AppInfo> {
  if (!isTauriRuntime()) {
    return {
      name: "WizSSH",
      version: "0.3.0",
      platform: "browser-preview",
      arch: "web",
      license: "Apache-2.0",
      mcp_status: "running",
    };
  }
  return invoke<AppInfo>("get_app_info");
}

export async function getMcpInfo(): Promise<McpServerInfo | null> {
  if (!isTauriRuntime()) return null;
  return invoke<McpServerInfo | null>("get_mcp_info");
}

export async function rotateMcpToken(): Promise<McpServerInfo | null> {
  if (!isTauriRuntime()) return null;
  return invoke<McpServerInfo | null>("rotate_mcp_token_cmd");
}

export async function pingMcpBridge(): Promise<McpPingResult> {
  if (!isTauriRuntime()) {
    return {
      ok: false,
      port: 0,
      latency_ms: 0,
      protocol_version: null,
      server_name: null,
      tool_count: 0,
      proxy_exists: false,
      proxy_binary_path: "wizssh-mcp-proxy",
      detail: "Browser preview (desktop runtime not attached).",
    };
  }
  return invoke<McpPingResult>("ping_mcp_bridge");
}

export async function exportPolicyBundle(
  format: string,
  profileIds?: string[] | null,
  label?: string | null,
  savePath?: string | null
): Promise<string> {
  return invoke<string>("export_policy_bundle", {
    format,
    profileIds: profileIds ?? null,
    label: label ?? null,
    savePath: savePath ?? null,
  });
}

export async function importPolicyBundle(
  filePath: string
): Promise<PolicyImportSummary> {
  return invoke<PolicyImportSummary>("import_policy_bundle", { filePath });
}

export async function listPolicyPresets(): Promise<PolicyProfile[]> {
  if (!isTauriRuntime()) return [];
  return invoke<PolicyProfile[]>("list_policy_presets");
}

export async function savePolicyProfile(profile: PolicyProfile): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke("save_policy_profile", { profile });
}

export async function resetPolicyProfile(id: string): Promise<PolicyProfile> {
  return invoke<PolicyProfile>("reset_policy_profile", { id });
}

export async function evaluatePathPreview(
  profileId: string,
  remotePath: string,
  breakGlassActive: boolean,
  extraReadPaths?: string[],
  extraWritePaths?: string[]
): Promise<PathAccessVerdict> {
  if (!isTauriRuntime()) {
    if (remotePath.includes(".env") || remotePath.includes("id_ed25519")) {
      return "secret_blocked";
    }
    if (profileId === "locked") return "out_of_scope";
    if (profileId === "prod" && !breakGlassActive) {
      return remotePath.startsWith("/etc/nginx") || remotePath.startsWith("/var/log")
        ? "read_only"
        : "out_of_scope";
    }
    return "read_write";
  }
  return invoke<PathAccessVerdict>("evaluate_path_preview", {
    profileId,
    remotePath,
    breakGlassActive,
    extraReadPaths: extraReadPaths ?? null,
    extraWritePaths: extraWritePaths ?? null,
  });
}

export async function evaluatePathsBatch(
  profileId: string,
  remotePaths: string[],
  breakGlassActive: boolean,
  extraReadPaths?: string[],
  extraWritePaths?: string[]
): Promise<PathAccessVerdict[]> {
  if (!isTauriRuntime()) {
    return Promise.all(
      remotePaths.map((p) =>
        evaluatePathPreview(
          profileId,
          p,
          breakGlassActive,
          extraReadPaths,
          extraWritePaths
        )
      )
    );
  }
  return invoke<PathAccessVerdict[]>("evaluate_paths_batch", {
    profileId,
    remotePaths,
    breakGlassActive,
    extraReadPaths: extraReadPaths ?? null,
    extraWritePaths: extraWritePaths ?? null,
  });
}

export async function evaluatePathWithProfile(
  profile: PolicyProfile,
  remotePath: string,
  breakGlassActive: boolean
): Promise<PathAccessVerdict> {
  if (!isTauriRuntime()) {
    return evaluatePathPreview(profile.id, remotePath, breakGlassActive);
  }
  return invoke<PathAccessVerdict>("evaluate_path_with_profile", {
    profile,
    remotePath,
    breakGlassActive,
  });
}

export async function listSshConfigHosts(): Promise<SshHostConfig[]> {
  if (!isTauriRuntime()) return [];
  return invoke<SshHostConfig[]>("list_ssh_config_hosts");
}

export async function sshConnect(params: {
  hostAlias: string;
  hostname: string;
  port: number;
  user: string;
  auth: AuthMethod;
  environment: EnvironmentTier;
  acceptUnknownHostKey: boolean;
  proxyJump?: string | null;
  proxyCommand?: string | null;
  forwardAgent?: boolean | null;
  extraReadPaths?: string[];
  extraWritePaths?: string[];
}): Promise<ConnectResponse> {
  return invoke<ConnectResponse>("ssh_connect", {
    ...params,
    proxyJump: params.proxyJump ?? null,
    proxyCommand: params.proxyCommand ?? null,
    forwardAgent: params.forwardAgent ?? null,
    extraReadPaths: params.extraReadPaths ?? null,
    extraWritePaths: params.extraWritePaths ?? null,
  });
}

export async function sshReconnect(sessionId: string): Promise<SessionSummary> {
  return invoke<SessionSummary>("ssh_reconnect", { sessionId });
}

export async function checkSessionHealth(sessionId: string): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  return invoke<boolean>("check_session_health", { sessionId });
}

export async function sshDisconnect(sessionId: string): Promise<boolean> {
  return invoke<boolean>("ssh_disconnect", { sessionId });
}

export async function forgetKnownHost(
  hostname: string,
  port: number
): Promise<boolean> {
  return invoke<boolean>("forget_known_host", { hostname, port });
}

export async function listSessions(): Promise<SessionSummary[]> {
  if (!isTauriRuntime()) return [];
  return invoke<SessionSummary[]>("list_sessions");
}

export async function setSessionEnvironment(
  sessionId: string,
  environment: EnvironmentTier
): Promise<SessionSummary> {
  return invoke<SessionSummary>("set_session_environment", {
    sessionId,
    environment,
  });
}

export async function toggleBreakGlass(
  sessionId: string,
  minutes?: number
): Promise<SessionSummary> {
  return invoke<SessionSummary>("toggle_break_glass", {
    sessionId,
    minutes: minutes ?? null,
  });
}

export async function setAutoApprove(
  sessionId: string,
  enabled: boolean,
  scope?: AutoApproveScope,
  minutes?: number | null
): Promise<SessionSummary> {
  return invoke<SessionSummary>("set_auto_approve", {
    sessionId,
    enabled,
    scope: scope ?? "files_only",
    minutes: minutes ?? null,
  });
}

export async function addFastAutoApproveRule(
  rule: string
): Promise<PolicyProfile> {
  return invoke<PolicyProfile>("add_fast_auto_approve_rule", { rule });
}

export async function setSudoPassword(
  sessionId: string,
  password: string,
  ttlSecs = 600
): Promise<SessionSummary> {
  return invoke<SessionSummary>("set_sudo_password", {
    sessionId,
    password,
    ttlSecs,
  });
}

export async function revokeSudo(sessionId: string): Promise<SessionSummary> {
  return invoke<SessionSummary>("revoke_sudo", { sessionId });
}

export async function updateActiveContext(
  sessionId: string,
  cwd: string | null,
  selectedPath: string | null
): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke("update_active_context", { sessionId, cwd, selectedPath });
}

export async function togglePinPath(
  sessionId: string,
  path: string
): Promise<string[]> {
  return invoke<string[]>("toggle_pin_path", { sessionId, path });
}

export async function sftpListDir(
  sessionId: string,
  path: string
): Promise<RemoteDirEntry[]> {
  return invoke<RemoteDirEntry[]>("sftp_list_dir", { sessionId, path });
}

export async function sftpReadFile(
  sessionId: string,
  path: string
): Promise<string> {
  return invoke<string>("sftp_read_file", { sessionId, path });
}

export async function sftpReadFileSafe(
  sessionId: string,
  path: string,
  maxBytes?: number
): Promise<SafeFileRead> {
  return invoke<SafeFileRead>("sftp_read_file_safe", {
    sessionId,
    path,
    maxBytes: maxBytes ?? null,
  });
}

export async function sftpReadFileTail(
  sessionId: string,
  path: string,
  maxTailBytes?: number
): Promise<SafeFileRead> {
  return invoke<SafeFileRead>("sftp_read_file_tail", {
    sessionId,
    path,
    maxTailBytes: maxTailBytes ?? null,
  });
}

export async function previewDiff(
  original: string,
  proposed: string
): Promise<DiffPreview> {
  return invoke<DiffPreview>("preview_diff", { original, proposed });
}

export async function sftpSaveFile(params: {
  sessionId: string;
  path: string;
  originalContent: string;
  newContent: string;
  useSudo: boolean;
  expectedSha256?: string | null;
  forceOverwrite?: boolean;
}): Promise<SaveFileResponse> {
  return invoke<SaveFileResponse>("sftp_save_file", {
    ...params,
    expectedSha256: params.expectedSha256 ?? null,
    forceOverwrite: params.forceOverwrite ?? false,
  });
}

export async function listFileSnapshots(
  hostAlias: string,
  path: string
): Promise<FileSnapshot[]> {
  return invoke<FileSnapshot[]>("list_file_snapshots", { hostAlias, path });
}

export async function rollbackFileSnapshot(
  sessionId: string,
  snapshotId: string,
  useSudo: boolean
): Promise<string> {
  return invoke<string>("rollback_file_snapshot", {
    sessionId,
    snapshotId,
    useSudo,
  });
}

export async function sftpMkdir(
  sessionId: string,
  path: string,
  useSudo = false
): Promise<void> {
  return invoke("sftp_mkdir", { sessionId, path, useSudo });
}

export async function sftpRename(
  sessionId: string,
  oldPath: string,
  newPath: string,
  useSudo = false
): Promise<void> {
  return invoke("sftp_rename", { sessionId, oldPath, newPath, useSudo });
}

export async function sftpRemove(
  sessionId: string,
  path: string,
  isDir: boolean,
  useSudo = false
): Promise<void> {
  return invoke("sftp_remove", { sessionId, path, isDir, useSudo });
}

export async function sshExecCommand(params: {
  sessionId: string;
  command: string;
  cwd?: string;
  useSudo?: boolean;
}): Promise<ExecResult> {
  return invoke<ExecResult>("ssh_exec_command", {
    sessionId: params.sessionId,
    command: params.command,
    cwd: params.cwd ?? null,
    useSudo: params.useSudo ?? false,
  });
}

export async function getServerVitals(
  sessionId: string
): Promise<ServerVitals> {
  return invoke<ServerVitals>("get_server_vitals", { sessionId });
}

export async function getContextActions(
  path: string,
  isDir: boolean
): Promise<ContextAction[]> {
  return invoke<ContextAction[]>("get_context_actions", { path, isDir });
}

export async function listAuditEvents(limit = 100): Promise<AuditEvent[]> {
  if (!isTauriRuntime()) return [];
  return invoke<AuditEvent[]>("list_audit_events", { limit });
}

export async function exportAuditScript(
  format: "sh" | "jsonl"
): Promise<string> {
  return invoke<string>("export_audit_script", { format });
}

export async function queryAuditEvents(
  filter: AuditQueryFilter = {}
): Promise<AuditQueryResult> {
  if (!isTauriRuntime()) {
    return {
      events: [],
      stats: {
        total_matched: 0,
        total_all: 0,
        ai_events: 0,
        human_events: 0,
        blocked_or_rejected: 0,
        prod_events: 0,
      },
      distinct_hosts: [],
    };
  }
  return invoke<AuditQueryResult>("query_audit_events", { filter });
}

export async function verifyAuditIntegrity(): Promise<AuditIntegrityReport> {
  if (!isTauriRuntime()) {
    return {
      total_events: 0,
      hashed_events: 0,
      legacy_unhashed: 0,
      valid: true,
      first_broken_id: null,
      message: "Browser preview",
    };
  }
  return invoke<AuditIntegrityReport>("verify_audit_integrity");
}

export async function exportAuditFiltered(
  format: AuditExportFormat,
  filter: AuditQueryFilter = {},
  savePath?: string | null
): Promise<string> {
  return invoke<string>("export_audit_filtered", {
    format,
    filter,
    savePath: savePath ?? null,
  });
}

export async function resolveHitlApproval(
  requestId: string,
  decision: ApprovalDecision
): Promise<boolean> {
  return invoke<boolean>("resolve_hitl_approval", { requestId, decision });
}

export async function sshSearchFiles(params: {
  sessionId: string;
  path: string;
  query: string;
  mode: "name" | "content";
}): Promise<string[]> {
  return invoke<string[]>("ssh_search_files", params);
}

export async function sshFolderSizes(
  sessionId: string,
  dirPath: string,
  folderNames: string[]
): Promise<Record<string, number>> {
  if (!isTauriRuntime() || folderNames.length === 0) return {};
  return invoke<Record<string, number>>("ssh_folder_sizes", {
    sessionId,
    dirPath,
    folderNames,
  });
}

export async function cancelTransfer(transferId: string): Promise<boolean> {
  return invoke<boolean>("cancel_transfer", { transferId });
}

export async function ptyOpen(
  sessionId: string,
  cols: number,
  rows: number,
  forceRestart = false
): Promise<string> {
  return invoke<string>("pty_open", {
    sessionId,
    cols,
    rows,
    forceRestart,
  });
}

export async function ptyClose(sessionId: string): Promise<void> {
  return invoke("pty_close", { sessionId });
}

export async function ptyWrite(
  sessionId: string,
  data: string
): Promise<void> {
  return invoke("pty_write", { sessionId, data });
}

export async function ptyResize(
  sessionId: string,
  cols: number,
  rows: number
): Promise<void> {
  return invoke("pty_resize", { sessionId, cols, rows });
}

export async function onPtyClosed(
  sessionId: string,
  cb: () => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen(`wizssh://pty-closed::${sessionId}`, () => cb());
}

export async function onAiActivity(
  cb: (ev: AiActivityEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<AiActivityEvent>("wizssh://ai-activity", (e) => cb(e.payload));
}

export async function onHitlRequest(
  cb: (prompt: HitlPromptEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<HitlPromptEvent>("wizssh://hitl-request", (e) => cb(e.payload));
}

export async function onHitlResolved(
  cb: (ev: { request_id: string; status: string }) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<{ request_id: string; status: string }>(
    "wizssh://hitl-resolved",
    (e) => cb(e.payload)
  );
}

export async function onPtyData(
  sessionId: string,
  cb: (chunk: string) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<string>(`wizssh://pty-data::${sessionId}`, (e) =>
    cb(e.payload)
  );
}

export async function onTransferProgress(
  cb: (ev: TransferProgressEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<TransferProgressEvent>("wizssh://transfer-progress", (e) =>
    cb(e.payload)
  );
}

export async function onOpenConnectDialog(
  cb: (ev: OpenConnectDialogEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<OpenConnectDialogEvent>("wizssh://open-connect-dialog", (e) =>
    cb(e.payload)
  );
}

export async function onSessionOpened(
  cb: (session: SessionSummary) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<SessionSummary>("wizssh://session-opened", (e) =>
    cb(e.payload)
  );
}

export async function sftpChmod(
  sessionId: string,
  path: string,
  modeOctal: string,
  useSudo = false
): Promise<void> {
  return invoke("sftp_chmod", { sessionId, path, modeOctal, useSudo });
}

export async function sftpUploadFile(params: {
  sessionId: string;
  localPath: string;
  remotePath: string;
  useSudo?: boolean;
}): Promise<number> {
  return invoke<number>("sftp_upload_file", {
    sessionId: params.sessionId,
    localPath: params.localPath,
    remotePath: params.remotePath,
    useSudo: params.useSudo ?? false,
  });
}

export async function sftpDownloadFile(params: {
  sessionId: string;
  remotePath: string;
  localPath: string;
}): Promise<number> {
  return invoke<number>("sftp_download_file", params);
}

export async function listSavedHosts(): Promise<SavedHostProfile[]> {
  if (!isTauriRuntime()) return [];
  return invoke<SavedHostProfile[]>("list_saved_hosts");
}

export async function saveHostProfile(
  profile: SavedHostProfile,
  secret?: string | null
): Promise<SavedHostProfile> {
  return invoke<SavedHostProfile>("save_host_profile", {
    profile,
    secret: secret ?? null,
  });
}

export async function getSavedHostSecret(
  alias: string
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return invoke<string | null>("get_saved_host_secret", { alias });
}

export async function deleteSavedHost(alias: string): Promise<void> {
  return invoke("delete_saved_host", { alias });
}

export async function listBookmarks(
  hostAlias: string
): Promise<FolderBookmark[]> {
  if (!isTauriRuntime()) return [];
  return invoke<FolderBookmark[]>("list_bookmarks", { hostAlias });
}

export async function addBookmark(
  hostAlias: string,
  label: string,
  remotePath: string
): Promise<FolderBookmark> {
  return invoke<FolderBookmark>("add_bookmark", {
    hostAlias,
    label,
    remotePath,
  });
}

export async function removeBookmark(
  hostAlias: string,
  remotePath: string
): Promise<void> {
  return invoke("remove_bookmark", { hostAlias, remotePath });
}

export async function listHiddenSshHosts(): Promise<string[]> {
  if (!isTauriRuntime()) return [];
  return invoke<string[]>("list_hidden_ssh_hosts");
}

export async function hideSshHost(alias: string): Promise<string[]> {
  return invoke<string[]>("hide_ssh_host", { alias });
}

export async function unhideSshHost(alias: string): Promise<string[]> {
  return invoke<string[]>("unhide_ssh_host", { alias });
}

export async function triggerHitlDemo(
  sessionId?: string | null
): Promise<string> {
  return invoke<string>("trigger_hitl_demo", {
    sessionId: sessionId ?? null,
  });
}

// ---------------------------------------------------------------------------
// Module A — System Health & Triage
// ---------------------------------------------------------------------------

export interface HealthAlert {
  severity: "critical" | "warning";
  category: string;
  title: string;
  detail: string;
}

export interface DiskMount {
  filesystem: string;
  fs_type: string;
  mount: string;
  used_kb: number;
  avail_kb: number;
  total_kb: number;
  used_pct: number;
  inode_pct: number | null;
}

export interface ProcessInfo {
  pid: number;
  user: string;
  cpu_pct: number;
  mem_pct: number;
  state: string;
  command: string;
  suspicious_reason: string | null;
}

export interface ListeningPort {
  proto: string;
  local_addr: string;
  port: string;
  process: string;
  exposed_all: boolean;
}

export interface FailedService {
  unit: string;
  load: string;
  active: string;
  sub: string;
  description: string;
}

export interface SystemHealthReport {
  os_name: string;
  kernel: string;
  uptime: string;
  cpu_cores: number;
  cpu_usage_pct: number | null;
  iowait_pct: number | null;
  cpu_model: string;
  virtualization: string;
  ip_addresses: string[];
  timezone: string;
  ntp_synced: boolean | null;
  reboot_required: boolean;
  firewall_status: string;
  load_1m: number;
  load_5m: number;
  load_15m: number;
  mem_used_mb: number;
  mem_total_mb: number;
  swap_used_mb: number;
  swap_total_mb: number;
  logged_in_users: number;
  zombie_count: number;
  oom_events_recent: number;
  mounts: DiskMount[];
  top_processes: ProcessInfo[];
  failed_services: FailedService[];
  listening_ports: ListeningPort[];
  alerts: HealthAlert[];
  collected_at_epoch_ms: number;
}

export async function getSystemHealth(
  sessionId: string
): Promise<SystemHealthReport> {
  return invoke<SystemHealthReport>("get_system_health", { sessionId });
}

export async function getServiceLogs(params: {
  sessionId: string;
  unit: string;
  lines?: number;
  useSudo?: boolean;
}): Promise<string> {
  return invoke<string>("get_service_logs", {
    sessionId: params.sessionId,
    unit: params.unit,
    lines: params.lines ?? 100,
    useSudo: params.useSudo ?? false,
  });
}

// ---------------------------------------------------------------------------
// Module B — Docker Standalone
// ---------------------------------------------------------------------------

export type DockerRuntimeMode =
  | { kind: "standalone" }
  | { kind: "swarm"; node_state: string }
  | { kind: "kubernetes"; indicator: string }
  | { kind: "not_installed" }
  | { kind: "daemon_unavailable"; message: string }
  | { kind: "permission_denied"; message: string };

export interface DockerMount {
  kind: string;
  name: string;
  source: string;
  destination: string;
}

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
  created: string;
  compose_project: string | null;
  compose_dir: string | null;
  networks: string[];
  mounts: DockerMount[];
  is_unhealthy: boolean;
}

export interface DockerOverview {
  mode: DockerRuntimeMode;
  docker_version: string | null;
  containers: DockerContainer[];
  running_count: number;
  stopped_count: number;
  issue_count: number;
  used_sudo: boolean;
}

export type DockerContainerAction = "start" | "stop" | "restart";

export async function dockerGetOverview(
  sessionId: string,
  useSudo = false
): Promise<DockerOverview> {
  return invoke<DockerOverview>("docker_get_overview", { sessionId, useSudo });
}

export async function dockerContainerLogs(params: {
  sessionId: string;
  containerId: string;
  tailLines?: number;
  useSudo?: boolean;
}): Promise<string> {
  return invoke<string>("docker_container_logs", {
    sessionId: params.sessionId,
    containerId: params.containerId,
    tailLines: params.tailLines ?? 150,
    useSudo: params.useSudo ?? false,
  });
}

export async function dockerContainerAction(params: {
  sessionId: string;
  containerId: string;
  action: DockerContainerAction;
  useSudo?: boolean;
}): Promise<ExecResult> {
  return invoke<ExecResult>("docker_container_action", {
    sessionId: params.sessionId,
    containerId: params.containerId,
    action: params.action,
    useSudo: params.useSudo ?? false,
  });
}

// ---------------------------------------------------------------------------
// Module C — Terminal Shell History & Saved Command Snippets
// ---------------------------------------------------------------------------

export interface ShellHistoryEntry {
  command: string;
  count: number;
}

export interface ShellHistoryResponse {
  recent: string[];
  top_used: ShellHistoryEntry[];
  source: string;
}

export interface CommandSnippet {
  id: string;
  label: string;
  command: string;
  category: string;
}

export async function getShellHistory(
  sessionId: string
): Promise<ShellHistoryResponse> {
  return invoke<ShellHistoryResponse>("get_shell_history", { sessionId });
}

export async function listCommandSnippets(): Promise<CommandSnippet[]> {
  if (!isTauriRuntime()) return [];
  return invoke<CommandSnippet[]>("list_command_snippets");
}

export async function saveCommandSnippet(params: {
  id?: string | null;
  label: string;
  command: string;
  category?: string | null;
}): Promise<CommandSnippet> {
  return invoke<CommandSnippet>("save_command_snippet", {
    id: params.id ?? null,
    label: params.label,
    command: params.command,
    category: params.category ?? null,
  });
}

export async function deleteCommandSnippet(id: string): Promise<void> {
  return invoke("delete_command_snippet", { id });
}
