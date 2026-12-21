use async_trait::async_trait;
use thiserror::Error;

use crate::core::models::{ApprovalDecision, ApprovalRequest, AuditEvent, PolicyProfile};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("policy not found: {0}")]
    PolicyNotFound(String),
    #[error("policy parse error: {0}")]
    PolicyParse(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("credential error: {0}")]
    Credential(String),
    #[error("approval channel unavailable: {0}")]
    ApprovalUnavailable(String),
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Open-Core boundary #1: supplies policy profiles for hosts/environments.
/// OSS implementation reads/writes local TOML files; future EE can sync read-only team policies.
#[async_trait]
pub trait PolicyProvider: Send + Sync {
    async fn list_profiles(&self) -> CoreResult<Vec<PolicyProfile>>;
    async fn get_profile(&self, id: &str) -> CoreResult<PolicyProfile>;
    async fn save_profile(&self, profile: PolicyProfile) -> CoreResult<()>;
    async fn reset_profile(&self, id: &str) -> CoreResult<PolicyProfile>;
}

/// Open-Core boundary #2: records human and AI actions into an audit trail.
/// OSS writes to local SQLite/JSONL; future EE can stream immutably to SIEM/S3/OTel.
#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record(&self, event: AuditEvent) -> CoreResult<()>;
    async fn recent(&self, limit: usize) -> CoreResult<Vec<AuditEvent>>;
}

/// Open-Core boundary #3: obtains human authorization for HITL-gated operations.
/// OSS prompts in the desktop HITL modal; future EE can support 4-eyes Slack/Teams approval.
#[async_trait]
pub trait ApprovalChannel: Send + Sync {
    async fn request_approval(&self, request: ApprovalRequest) -> CoreResult<ApprovalDecision>;
    async fn cancel_by_rpc_id(&self, _rpc_id: &str) -> bool {
        false
    }
}

/// Open-Core boundary #4: stores and retrieves SSH key passphrases or secrets securely.
/// OSS uses the native OS Keychain (`keyring`); future EE can integrate Vault/SSO/ephemeral certs.
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn get_secret(&self, key: &str) -> CoreResult<Option<String>>;
    async fn set_secret(&self, key: &str, value: &str) -> CoreResult<()>;
    async fn delete_secret(&self, key: &str) -> CoreResult<()>;
}
