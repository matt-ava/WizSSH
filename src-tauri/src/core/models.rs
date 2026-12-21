use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Scope of optional Auto-Approve fast mode on `OPEN` (`dev`) sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoApproveScope {
    /// Auto-approve `propose_file_edit` inside `write_paths` (snapshots & Secret Shield stay active).
    #[default]
    FilesOnly,
    /// Auto-approve file writes + allowlisted dev commands (`fast_auto_approve_allow`) + Docker actions
    /// (Secret Shield, `hard_block`, `sudo`, and `env` always remain enforced).
    FilesAndCommands,
    /// Explicit opt-in full-dev mode on `OPEN` (`dev`) sessions: auto-approves file writes and all
    /// commands except Secret Shield (`deny_paths`), `hard_block`, `sudo`/`doas`/`su`, and `env` HITL.
    FullDev,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentTier {
    Dev,
    Staging,
    Prod,
    Locked,
}

/// Effective AI visibility/access verdict for a specific remote path (used by Policy Engine & AI Lens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccessVerdict {
    /// Explicitly blocked by Secret Shield (`deny_paths`) — highest precedence.
    SecretBlocked,
    /// Outside `read_paths` — hidden/denied to AI.
    OutOfScope,
    /// Readable by AI, not writable.
    ReadOnly,
    /// Readable and writable by AI (still subject to Diff + HITL and Break-Glass on PROD).
    ReadWrite,
}

/// Command classification tier produced by the shell policy analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandRiskTier {
    AutoAllow,
    RequireHitl,
    HardBlock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathScope {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub deny_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandPolicy {
    pub auto_allow: Vec<String>,
    pub require_hitl: Vec<String>,
    pub hard_block: Vec<String>,
    /// Explicit allowlist of dev commands eligible for `OPEN` (`dev`) Fast Auto-Approve.
    /// Any command not matching `auto_allow` or `fast_auto_approve_allow` falls back to HITL.
    #[serde(default)]
    pub fast_auto_approve_allow: Vec<String>,
}

/// Declarative policy profile persisted as TOML and editable in the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProfile {
    pub id: String,
    pub name: String,
    pub environment: EnvironmentTier,
    pub description: String,
    pub mcp_visible: bool,
    pub allow_ai_writes: bool,
    pub require_break_glass_for_writes: bool,
    pub require_diff_on_write: bool,
    #[serde(default)]
    pub auto_approve_commands: bool,
    pub auto_snapshot_on_write: bool,
    pub paths: PathScope,
    pub commands: CommandPolicy,
}

/// Origin of an audited action (human operator vs external MCP client).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActorOrigin {
    Human,
    McpClient { client_name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub host_alias: String,
    pub environment: EnvironmentTier,
    pub actor: ActorOrigin,
    pub action: String,
    pub target: Option<String>,
    pub decision: String,
    pub exit_code: Option<i32>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalPayload {
    FileWrite {
        path: String,
        original_content: String,
        proposed_content: String,
        use_sudo: bool,
    },
    CommandExec {
        command: String,
        cwd: String,
        use_sudo: bool,
        risk: CommandRiskTier,
        #[serde(default)]
        env: Vec<(String, String)>,
        /// Set when OPEN Fast Auto-Approve (Files + Cmds) is active on the session,
        /// explaining why this specific command still required HITL confirmation.
        #[serde(default)]
        auto_approve_bypass_reason: Option<String>,
        /// Optional concise prefix rule (e.g. `helm status`) the operator can add
        /// to `OPEN`'s `fast_auto_approve_allow` in 1 click when eligible.
        #[serde(default)]
        suggested_allow_rule: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: Uuid,
    pub session_id: String,
    pub host_alias: String,
    pub environment: EnvironmentTier,
    pub client_name: String,
    pub reason: String,
    pub payload: ApprovalPayload,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub rpc_request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    ApprovedWithEdits { modified_value: String },
    Rejected { reason: String },
    TimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub license: String,
    pub mcp_status: String,
}
