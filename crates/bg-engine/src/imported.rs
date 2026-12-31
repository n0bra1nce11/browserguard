//! The parts of a stored package report that later steps read back, and package comparison.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::evidence::Limitation;
use crate::inventory::{Delta, host_delta, name_delta};
use crate::js::Reference;

const MAX_FILES: usize = 500;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Lists<T> {
    pub required: Vec<T>,
    pub optional: Vec<T>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Scope {
    pub pattern: String,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Script {
    pub matches: Vec<Scope>,
    pub scripts: Vec<String>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct Background {
    pub files: Vec<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub name: Option<String>,
    pub version: Option<String>,
    pub claimed_id: Option<String>,
    pub permissions: Lists<String>,
    pub hosts: Lists<Scope>,
    pub content_scripts: Vec<Script>,
    pub background: Option<Background>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct File {
    pub name: String,
    pub size: u32,
    pub sha256: Option<String>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct SourceFile {
    pub file: String,
    pub references: Vec<Reference>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    pub file_name: String,
    pub sha256: String,
    pub complete: bool,
    pub manifest: Option<Manifest>,
    pub entries: Vec<File>,
    pub scripts: Vec<SourceFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Pair {
    pub before: Option<String>,
    pub after: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct FileDelta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub truncated: bool,
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    pub identical: bool,
    pub name: Pair,
    pub version: Pair,
    pub required_permissions: Delta,
    pub optional_permissions: Delta,
    pub required_hosts: Delta,
    pub optional_hosts: Delta,
    pub content_script_hosts: Delta,
    pub files: FileDelta,
    pub references: Delta,
    pub limitations: Vec<Limitation>,
}

fn patterns(scopes: &[Scope]) -> Vec<String> {
    scopes.iter().map(|s| s.pattern.clone()).collect()
}

fn references(p: &Package) -> Vec<String> {
    let set: BTreeSet<String> = p
        .scripts
        .iter()
        .flat_map(|s| &s.references)
        .map(|r| {
            let category = serde_json::to_value(r.category).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
            let origin = r.origin.as_ref().map_or(String::new(), |o| format!(" ({o})"));
            format!("{category}: {}{origin}", r.name)
        })
        .collect();
    set.into_iter().collect()
}

#[must_use]
pub fn compare(before: &Package, after: &Package) -> Comparison {
    let files = |p: &Package| p.entries.iter().map(|f| (f.name.clone(), (f.size, f.sha256.clone()))).collect::<BTreeMap<_, _>>();
    let (old, new) = (files(before), files(after));
    let mut delta = FileDelta { added: Vec::new(), removed: Vec::new(), changed: Vec::new(), truncated: false };
    let mut unknown = 0usize;
    for (name, now) in &new {
        match old.get(name) {
            None => delta.added.push(name.clone()),
            Some(then) if then.0 != now.0 || (then.1.is_some() && now.1.is_some() && then.1 != now.1) => delta.changed.push(name.clone()),
            Some(then) if then.1.is_none() || now.1.is_none() => unknown += usize::from(!name.ends_with('/')),
            Some(_) => {}
        }
    }
    delta.removed = old.keys().filter(|n| !new.contains_key(*n)).cloned().collect();
    for list in [&mut delta.added, &mut delta.removed, &mut delta.changed] {
        if list.len() > MAX_FILES {
            list.truncate(MAX_FILES);
            delta.truncated = true;
        }
    }
    let mut limitations = Vec::new();
    if !before.complete || !after.complete {
        limitations.push(Limitation::new(
            "comparison_partial",
            "At least one package was not fully analyzed, so some differences may be missing.",
        ));
    }
    if unknown > 0 {
        limitations
            .push(Limitation::new("files_not_compared", format!("{unknown} file(s) have no hash on one side and could not be compared.")));
    }
    let references = name_delta(&references(before), &references(after));
    let scripts: BTreeSet<&str> = after.scripts.iter().map(|s| s.file.as_str()).collect();
    if !references.removed.is_empty()
        && delta.added.iter().chain(&delta.changed).any(|f| f != "manifest.json" && !scripts.contains(f.as_str()))
    {
        limitations.push(Limitation::new(
            "moved_code",
            "Code patterns are gone, but files that were not recognized as scripts are new or changed. The code may have moved there.",
        ));
    }
    if before.manifest.is_none() || after.manifest.is_none() {
        limitations
            .push(Limitation::new("manifest_not_compared", "A manifest is missing on one side, so permissions could not be compared."));
    }
    let get = |p: &Package, f: &dyn Fn(&Manifest) -> Vec<String>| p.manifest.as_ref().map(f).unwrap_or_default();
    let both = before.manifest.is_some() && after.manifest.is_some();
    let names = |f: &dyn Fn(&Manifest) -> Vec<String>| if both { name_delta(&get(before, f), &get(after, f)) } else { Delta::default() };
    let hosts = |f: &dyn Fn(&Manifest) -> Vec<String>| if both { host_delta(&get(before, f), &get(after, f)) } else { Delta::default() };
    let text = |f: &dyn Fn(&Manifest) -> Option<String>| Pair {
        before: before.manifest.as_ref().and_then(f),
        after: after.manifest.as_ref().and_then(f),
    };
    Comparison {
        identical: before.sha256 == after.sha256,
        name: text(&|m| m.name.clone()),
        version: text(&|m| m.version.clone()),
        required_permissions: names(&|m| m.permissions.required.clone()),
        optional_permissions: names(&|m| m.permissions.optional.clone()),
        required_hosts: hosts(&|m| patterns(&m.hosts.required)),
        optional_hosts: hosts(&|m| patterns(&m.hosts.optional)),
        content_script_hosts: hosts(&|m| m.content_scripts.iter().flat_map(|c| patterns(&c.matches)).collect()),
        files: delta,
        references,
        limitations,
    }
}
