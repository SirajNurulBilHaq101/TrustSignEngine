use ts_ledger::RuleError;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("permintaan tidak valid: {0}")]
    BadRequest(String),
    #[error("ditolak aturan ledger: {0}")]
    Rejected(RuleError),
    #[error("konflik: {0}")]
    Conflict(String),
    #[error("tidak ditemukan: {0}")]
    NotFound(String),
    #[error("kesalahan internal: {0}")]
    Internal(String),
}

impl EngineError {
    pub fn internal(e: impl std::fmt::Display) -> Self {
        EngineError::Internal(e.to_string())
    }

    pub fn code(&self) -> &'static str {
        match self {
            EngineError::BadRequest(_) => "BAD_REQUEST",
            EngineError::Rejected(_) => "RULE_REJECTED",
            EngineError::Conflict(_) => "CONFLICT",
            EngineError::NotFound(_) => "NOT_FOUND",
            EngineError::Internal(_) => "INTERNAL",
        }
    }
}
