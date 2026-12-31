//! Shared evidence vocabulary. Every statement in a result carries one of these.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Reported directly by a supported browser API.
    Observed,
    /// Written in an imported manifest.
    Declared,
    /// Concluded by a documented deterministic rule.
    Derived,
    /// A static source pattern that needs review.
    Indicator,
    /// Unavailable or unsupported.
    Unknown,
    /// Sources disagree.
    Conflicting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    BrowserApi,
    BrowserEvent,
    ManifestImport,
    PackageImport,
    RuleEngine,
    Policy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub source: EvidenceSource,
    pub statement: String,
    /// Location such as a manifest key or `file:line:column`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl Evidence {
    #[must_use]
    pub fn new(kind: EvidenceKind, source: EvidenceSource, statement: impl Into<String>) -> Self {
        Self {
            kind,
            source,
            statement: statement.into(),
            location: None,
        }
    }
    #[must_use]
    pub fn at(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }
}

/// Something the analysis could not cover, stated explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limitation {
    pub code: String,
    pub detail: String,
}

impl Limitation {
    #[must_use]
    pub fn new(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineError {
    pub code: &'static str,
    pub message: String,
}

impl EngineError {
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
