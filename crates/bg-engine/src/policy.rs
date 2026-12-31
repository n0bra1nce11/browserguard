//! Declarative advisory policies. A policy is data with a fixed set of conditions.
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::evidence::EngineError;
use crate::inventory::{Change, ChangeKind, Extension};
use crate::patterns::{HostScope, ScopeBreadth};
use crate::permissions::Severity;
use crate::text::units;

pub const SCHEMA: &str = "browserguard.policy/1";
const MAX_RULES: usize = 50;
const MAX_VALUES: usize = 1000;
const MAX_ID: usize = 256;
const MAX_TEXT: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub schema: String,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub rules: Vec<PolicyRule>,
    #[serde(default)]
    pub exceptions: Vec<Exception>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRule {
    pub id: String,
    pub severity: Severity,
    pub when: Condition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Exception {
    pub extension_id: String,
    pub rule_id: String,
    pub reason: String,
    /// The evidence that the person saw. Without it, the exception covers all later evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Condition {
    /// The extension identifier is not on the approved list.
    NotApproved { approved_ids: Vec<String> },
    /// A reported permission is on this list.
    PermissionDenied { permissions: Vec<String> },
    /// One extension reports a permission outside its expected list.
    PermissionNotExpected { extension_id: String, allowed_permissions: Vec<String> },
    /// Reported host access is wider than this.
    HostScopeExceeds { max_breadth: ScopeBreadth },
    /// Installed in one of these ways.
    InstallType { install_types: Vec<String> },
    /// One of these changes was recorded.
    Change { kinds: Vec<ChangeKind> },
}

pub enum Outcome {
    NotApplicable,
    Pass,
    Unknown,
    /// A sentence, and the exact values behind it.
    Mismatch(String, Vec<String>),
}

fn invalid(message: impl Into<String>) -> EngineError {
    EngineError::new("policy_invalid", message)
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, EngineError> {
        if text.len() > 256 * 1024 {
            return Err(invalid("The policy is too large."));
        }
        let policy: Self =
            serde_json::from_str(text).map_err(|e| invalid(format!("The policy was rejected: {}", crate::text::label(&e.to_string()))))?;
        policy.check()?;
        Ok(policy)
    }

    pub fn check(&self) -> Result<(), EngineError> {
        if self.schema != SCHEMA {
            return Err(invalid(format!("The policy schema must be \"{SCHEMA}\".")));
        }
        let identifier = |s: &str| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if !identifier(&self.id) || !self.rules.iter().all(|r| identifier(&r.id)) {
            return Err(invalid("Identifiers may use letters, digits, \"-\", \"_\" and \".\", up to 64 characters."));
        }
        if self.name.trim().is_empty() || units(&self.name) > MAX_TEXT || units(&self.description) > MAX_TEXT {
            return Err(invalid("The policy needs a name, and texts may have up to 500 characters."));
        }
        if self.rules.is_empty() || self.rules.len() > MAX_RULES || self.exceptions.len() > MAX_VALUES {
            return Err(invalid(format!("A policy needs between 1 and {MAX_RULES} rules.")));
        }
        let ids: HashSet<&str> = self.rules.iter().map(|r| r.id.as_str()).collect();
        if ids.len() != self.rules.len() {
            return Err(invalid("Each rule needs its own identifier."));
        }
        for e in &self.exceptions {
            if units(&e.extension_id) > MAX_ID {
                return Err(invalid("An extension identifier is too long."));
            }
            if !ids.contains(e.rule_id.as_str()) {
                return Err(invalid("An exception names a rule that does not exist."));
            }
            if e.reason.trim().is_empty() || units(&e.reason) > MAX_TEXT {
                return Err(invalid("Each exception needs a reason of up to 500 characters."));
            }
        }
        for rule in &self.rules {
            if matches!(&rule.when, Condition::PermissionNotExpected { extension_id, .. } if units(extension_id) > MAX_ID) {
                return Err(invalid("An extension identifier is too long."));
            }
            let values = match &rule.when {
                Condition::NotApproved { approved_ids: v }
                | Condition::PermissionDenied { permissions: v }
                | Condition::PermissionNotExpected { allowed_permissions: v, .. }
                | Condition::InstallType { install_types: v } => v,
                Condition::HostScopeExceeds { .. } => continue,
                Condition::Change { kinds } if kinds.is_empty() => return Err(invalid("A change rule needs at least one kind of change.")),
                Condition::Change { kinds } if kinds.iter().enumerate().any(|(i, k)| kinds.iter().take(i).any(|o| o == k)) => {
                    return Err(invalid("A change rule names the same kind of change twice."));
                }
                Condition::Change { .. } => continue,
            };
            if values.len() > MAX_VALUES || values.iter().any(|s| units(s) > 256) {
                return Err(invalid("A rule has too many values, or a value is too long."));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn exception(&self, rule: &str, extension: &str, fingerprint: &str) -> Option<&str> {
        self.exceptions
            .iter()
            .find(|e| e.rule_id == rule && e.extension_id == extension && e.fingerprint.as_deref().is_none_or(|f| f == fingerprint))
            .map(|e| e.reason.as_str())
    }
}

impl Condition {
    #[must_use]
    pub fn evaluate(&self, e: &Extension, changes: &[Change]) -> Outcome {
        // Themes hold no permissions, and BrowserGuard does not judge itself by user policy.
        if e.is_self || (e.kind == "theme" && !matches!(self, Self::NotApproved { .. } | Self::Change { .. })) {
            return Outcome::NotApplicable;
        }
        match self {
            Self::NotApproved { approved_ids } if approved_ids.contains(&e.id) => Outcome::Pass,
            Self::NotApproved { .. } => Outcome::Mismatch("Its identifier is not on the approved list.".into(), Vec::new()),
            Self::PermissionDenied { permissions } => {
                let Some(reported) = &e.permissions else { return Outcome::Unknown };
                let hit: Vec<String> = reported.iter().filter(|p| permissions.contains(p)).cloned().collect();
                if hit.is_empty() {
                    Outcome::Pass
                } else {
                    Outcome::Mismatch(format!("It reports permissions that the policy denies: {}.", hit.join(", ")), hit)
                }
            }
            Self::PermissionNotExpected { extension_id, .. } if *extension_id != e.id => Outcome::NotApplicable,
            Self::PermissionNotExpected { allowed_permissions, .. } => {
                let Some(reported) = &e.permissions else { return Outcome::Unknown };
                let extra: Vec<String> = reported.iter().filter(|p| !allowed_permissions.contains(p)).cloned().collect();
                if extra.is_empty() {
                    Outcome::Pass
                } else {
                    Outcome::Mismatch(format!("It reports permissions that the policy does not expect: {}.", extra.join(", ")), extra)
                }
            }
            Self::HostScopeExceeds { max_breadth } => {
                let Some(hosts) = &e.host_permissions else { return Outcome::Unknown };
                let scopes: Vec<HostScope> = hosts.iter().map(|h| HostScope::parse(h)).collect();
                let wide: Vec<String> = scopes.iter().filter(|h| h.breadth > *max_breadth).map(|h| h.pattern.clone()).collect();
                if !wide.is_empty() {
                    let shown = wide.iter().take(10).map(String::as_str).collect::<Vec<_>>().join(", ");
                    Outcome::Mismatch(format!("It reports wider site access than the policy allows: {shown}."), wide)
                } else if scopes.iter().any(|h| h.breadth == ScopeBreadth::Unrecognized) {
                    Outcome::Unknown
                } else {
                    Outcome::Pass
                }
            }
            Self::InstallType { install_types } => match &e.install_type {
                None => Outcome::Unknown,
                Some(t) if install_types.contains(t) => {
                    Outcome::Mismatch(format!("Its reported installation type is \"{t}\"."), vec![t.clone()])
                }
                Some(_) => Outcome::Pass,
            },
            Self::Change { .. } => self.changed(&e.id, changes).unwrap_or(Outcome::Pass),
        }
    }

    /// The recorded changes of one item that this condition names. The item may be gone.
    #[must_use]
    pub fn changed(&self, id: &str, changes: &[Change]) -> Option<Outcome> {
        let Self::Change { kinds } = self else { return None };
        let hits: Vec<&Change> = changes.iter().filter(|c| c.extension_id == id && kinds.contains(&c.kind)).collect();
        let facts = hits.iter().map(|c| format!("{:?}@{}", c.kind, c.at.unwrap_or_default())).collect();
        hits.first().map(|c| Outcome::Mismatch(c.statement.clone(), facts))
    }
}
