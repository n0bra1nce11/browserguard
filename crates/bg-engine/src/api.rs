//! Typed request dispatcher. Unknown operations and unknown fields are rejected.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::RULESET_VERSION;
use crate::evidence::EngineError;
use crate::graph::{self, Bounds};
use crate::imported::{self, Package};
use crate::inventory::{self, Change, Extension};
use crate::limits::Limits;
use crate::package::PackageReport;
use crate::patterns::HostScope;
use crate::permissions::lookup;
use crate::policy::Policy;
use crate::rules::{self, PolicyProblem};
use crate::text::label;

/// Largest request accepted by [`handle`].
pub const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_ITEMS: usize = 5000;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", rename_all_fields = "camelCase", deny_unknown_fields)]
enum Request {
    Info {},
    AnalyzeManifest { file_name: String, text: String },
    DiffInventories { before: Vec<Extension>, after: Vec<Extension>, before_at: u64 },
    Assess { extensions: Vec<Extension>, changes: Vec<Change>, policies: Vec<Value> },
    ValidatePolicy { text: String },
    ComparePackages { before: Box<Package>, after: Box<Package> },
    BuildGraph { extensions: Vec<Extension>, packages: Vec<Package>, root: Option<String>, depth: usize, max_nodes: usize },
    ExplainAccess { permissions: Vec<String>, hosts: Vec<String> },
}

fn value(v: impl Serialize) -> Result<Value, EngineError> {
    serde_json::to_value(v).map_err(|_| EngineError::new("result_failed", "The result could not be written."))
}

fn bounded(lengths: &[usize]) -> Result<(), EngineError> {
    if lengths.iter().any(|n| *n > MAX_ITEMS) {
        return Err(EngineError::new("request_too_large", "The request holds too many items."));
    }
    Ok(())
}

/// Handles one JSON request.
pub fn handle(request: &str) -> Result<Value, EngineError> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(EngineError::new("request_too_large", "The request is larger than the engine accepts."));
    }
    let request: Request = serde_json::from_str(request)
        .map_err(|e| EngineError::new("request_invalid", format!("The request was rejected: {}", label(&e.to_string()))))?;
    let limits = Limits::default();
    match request {
        Request::Info {} => Ok(json!({ "rulesetVersion": RULESET_VERSION, "limits": limits })),
        Request::AnalyzeManifest { file_name, text } => Ok(package_result(PackageReport::from_manifest(&file_name, &text, &limits)?)),
        Request::DiffInventories { before, after, before_at } => {
            bounded(&[before.len(), after.len()])?;
            value(inventory::diff(&before, after, before_at))
        }
        Request::Assess { extensions, changes, policies } => {
            bounded(&[extensions.len(), changes.len(), policies.len()])?;
            // One damaged policy must not hide all other findings.
            let (mut usable, mut problems) = (Vec::new(), Vec::new());
            for raw in policies {
                match Policy::parse(&raw.to_string()) {
                    Ok(p) => usable.push(p),
                    Err(e) => problems.push(PolicyProblem {
                        policy_id: label(raw.get("id").and_then(Value::as_str).unwrap_or_default()),
                        message: e.message,
                    }),
                }
            }
            let mut result = rules::assess(&extensions, &changes, &usable);
            result.policy_problems = problems;
            value(result)
        }
        Request::ValidatePolicy { text } => value(Policy::parse(&text)?),
        Request::ComparePackages { before, after } => value(imported::compare(&before, &after)),
        Request::BuildGraph { extensions, packages, root, depth, max_nodes } => {
            bounded(&[extensions.len(), packages.len()])?;
            let bounds = Bounds {
                root: root.as_deref(),
                depth: depth.min(8),
                nodes: max_nodes.min(limits.max_graph_nodes),
                edges: limits.max_graph_edges,
            };
            value(graph::build(&extensions, &packages, &bounds))
        }
        Request::ExplainAccess { permissions, hosts } => {
            bounded(&[permissions.len(), hosts.len()])?;
            let names: Vec<Value> = permissions
                .iter()
                .map(|p| match lookup(p) {
                    Some(i) => json!({ "name": i.name, "known": true, "title": i.title, "category": i.category, "sensitivity": i.sensitivity, "capability": i.capability }),
                    None => json!({ "name": label(p), "known": false }),
                })
                .collect();
            Ok(json!({ "permissions": names, "hosts": hosts.iter().map(|h| HostScope::parse(h)).collect::<Vec<_>>() }))
        }
    }
}

/// A finished package report together with its findings.
#[must_use]
pub fn package_result(report: PackageReport) -> Value {
    let findings = rules::package_findings(&report);
    json!({ "report": report, "findings": findings })
}
