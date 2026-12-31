//! Installed extensions as the browser reported them, and changes between two reports.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::evidence::{Confidence, EvidenceSource};
use crate::patterns::{HostScope, covers};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastKnown {
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub at: u64,
}

/// `None` in a permission field means the browser did not report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Extension {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub install_type: Option<String>,
    pub permissions: Option<Vec<String>>,
    pub host_permissions: Option<Vec<String>>,
    #[serde(default)]
    pub disabled_reason: Option<String>,
    #[serde(default)]
    pub update_origin: Option<String>,
    #[serde(default)]
    pub is_self: bool,
    pub last_known: Option<LastKnown>,
    /// Fields the engine passes through unchanged.
    #[serde(flatten)]
    pub rest: BTreeMap<String, serde_json::Value>,
}

impl Extension {
    /// Reported access, or the last access seen before the browser stopped reporting it.
    fn known(&self, at: u64) -> Option<LastKnown> {
        match (&self.permissions, &self.host_permissions) {
            (Some(p), Some(h)) => Some(LastKnown { permissions: p.clone(), host_permissions: h.clone(), at }),
            _ => self.last_known.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Installed,
    /// Reported as removed by a browser event.
    Removed,
    /// Missing from the current list, without an event that explains why.
    NoLongerReported,
    Enabled,
    Disabled,
    VersionChanged,
    PermissionsExpanded,
    PermissionsReduced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub kind: ChangeKind,
    pub extension_id: String,
    pub name: String,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
    pub added_permissions: Vec<String>,
    pub removed_permissions: Vec<String>,
    pub added_hosts: Vec<String>,
    pub removed_hosts: Vec<String>,
    pub source: EvidenceSource,
    pub confidence: Confidence,
    pub statement: String,
    /// When a stored change was noticed. A fresh comparison leaves it empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryDiff {
    pub changes: Vec<Change>,
    /// The newer list, with last known access carried forward where needed.
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Delta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// Compares names exactly.
#[must_use]
pub fn name_delta(before: &[String], after: &[String]) -> Delta {
    let (b, a): (BTreeSet<_>, BTreeSet<_>) = (before.iter().collect(), after.iter().collect());
    Delta { added: a.difference(&b).map(|s| (*s).clone()).collect(), removed: b.difference(&a).map(|s| (*s).clone()).collect() }
}

/// Compares host patterns by what they cover, not by how they are written.
#[must_use]
pub fn host_delta(before: &[String], after: &[String]) -> Delta {
    let scopes = |v: &[String]| v.iter().map(|s| HostScope::parse(s)).collect::<Vec<_>>();
    // The http and https forms of a pattern together equal its "*" form.
    let joined = |v: &[String]| {
        let all: BTreeSet<&str> = v.iter().map(String::as_str).collect();
        let both = v.iter().filter_map(|s| s.strip_prefix("http://")).filter(|rest| all.contains(format!("https://{rest}").as_str()));
        both.map(|rest| HostScope::parse(&format!("*://{rest}"))).collect::<Vec<_>>()
    };
    let (b, a) = (scopes(before), scopes(after));
    let (wide_b, wide_a) = ([scopes(before), joined(before)].concat(), [scopes(after), joined(after)].concat());
    let beyond = |from: &[HostScope], than: &[HostScope]| {
        let set: BTreeSet<String> = from.iter().filter(|x| !than.iter().any(|y| covers(y, x))).map(|x| x.pattern.clone()).collect();
        set.into_iter().collect()
    };
    Delta { added: beyond(&a, &wide_b), removed: beyond(&b, &wide_a) }
}

fn change(kind: ChangeKind, e: &Extension, statement: String) -> Change {
    Change {
        kind,
        extension_id: e.id.clone(),
        name: e.name.clone(),
        from_version: None,
        to_version: Some(e.version.clone()),
        added_permissions: Vec::new(),
        removed_permissions: Vec::new(),
        added_hosts: Vec::new(),
        removed_hosts: Vec::new(),
        source: EvidenceSource::BrowserApi,
        confidence: Confidence::High,
        statement,
        at: None,
    }
}

#[must_use]
pub fn diff(before: &[Extension], after: Vec<Extension>, before_at: u64) -> InventoryDiff {
    let old: BTreeMap<&str, &Extension> = before.iter().map(|e| (e.id.as_str(), e)).collect();
    let present: BTreeSet<String> = after.iter().map(|e| e.id.clone()).collect();
    let mut changes = Vec::new();
    let mut extensions = Vec::with_capacity(after.len());
    for mut e in after {
        let Some(previous) = old.get(e.id.as_str()) else {
            changes.push(change(ChangeKind::Installed, &e, "The browser now lists this item. It was not in the previous list.".into()));
            extensions.push(e);
            continue;
        };
        let from = Some(previous.version.clone());
        if previous.version != e.version {
            changes.push(Change {
                from_version: from.clone(),
                ..change(
                    ChangeKind::VersionChanged,
                    &e,
                    format!("The reported version changed from {} to {}.", previous.version, e.version),
                )
            });
        }
        if previous.enabled != e.enabled {
            let (kind, word) = if e.enabled { (ChangeKind::Enabled, "enabled") } else { (ChangeKind::Disabled, "disabled") };
            changes
                .push(Change { from_version: from.clone(), ..change(kind, &e, format!("The browser now reports this item as {word}.")) });
        }
        let known = previous.known(before_at);
        match (&known, &e.permissions, &e.host_permissions) {
            (Some(k), Some(p), Some(h)) => {
                let (names, hosts) = (name_delta(&k.permissions, p), host_delta(&k.host_permissions, h));
                if !names.added.is_empty() || !hosts.added.is_empty() {
                    changes.push(Change {
                        from_version: from.clone(),
                        added_permissions: names.added,
                        added_hosts: hosts.added,
                        ..change(ChangeKind::PermissionsExpanded, &e, "The browser reports more access than before.".into())
                    });
                }
                if !names.removed.is_empty() || !hosts.removed.is_empty() {
                    changes.push(Change {
                        from_version: from,
                        removed_permissions: names.removed,
                        removed_hosts: hosts.removed,
                        ..change(ChangeKind::PermissionsReduced, &e, "The browser reports less access than before.".into())
                    });
                }
                e.last_known = None;
            }
            (Some(k), _, _) => e.last_known = Some(k.clone()),
            (None, _, _) => {}
        }
        extensions.push(e);
    }
    for e in before.iter().filter(|e| !present.contains(&e.id)) {
        changes.push(Change {
            from_version: Some(e.version.clone()),
            to_version: None,
            confidence: Confidence::Medium,
            ..change(
                ChangeKind::NoLongerReported,
                e,
                "The browser no longer lists this item. No removal event was seen, so the reason is unknown.".into(),
            )
        });
    }
    InventoryDiff { changes, extensions }
}
