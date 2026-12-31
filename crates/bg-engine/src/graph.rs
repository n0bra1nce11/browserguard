//! Access relationship graph. Every edge names its evidence, and possible reach is always
//! marked as possible.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::Serialize;

use crate::evidence::{EvidenceKind, EvidenceSource, Limitation};
use crate::imported::Package;
use crate::inventory::Extension;
use crate::js::Category;
use crate::patterns::{HostScope, ScopeBreadth};
use crate::permissions::lookup;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub id: String,
    pub kind: &'static str,
    pub label: String,
    /// `installed`, `imported` or `catalogue`.
    pub origin: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub relation: &'static str,
    pub evidence: EvidenceKind,
    pub source: EvidenceSource,
    pub statement: String,
    pub potential: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub truncated: bool,
    pub limitations: Vec<Limitation>,
}

pub struct Bounds<'a> {
    pub root: Option<&'a str>,
    pub depth: usize,
    pub nodes: usize,
    pub edges: usize,
}

#[derive(Default)]
struct Builder {
    nodes: BTreeMap<String, Node>,
    edges: Vec<Edge>,
    seen: BTreeSet<(String, String, &'static str)>,
}

impl Builder {
    fn node(&mut self, id: String, kind: &'static str, label: &str, origin: &'static str, detail: Option<String>) -> String {
        self.nodes.entry(id.clone()).or_insert_with(|| Node { id: id.clone(), kind, label: label.to_owned(), origin, detail });
        id
    }
    #[allow(clippy::too_many_arguments)]
    fn edge(
        &mut self,
        from: &str,
        to: &str,
        relation: &'static str,
        evidence: EvidenceKind,
        source: EvidenceSource,
        potential: bool,
        statement: String,
    ) {
        if self.seen.insert((from.to_owned(), to.to_owned(), relation)) {
            self.edges.push(Edge { from: from.to_owned(), to: to.to_owned(), relation, evidence, source, statement, potential });
        }
    }
    fn permission(&mut self, name: &str) -> String {
        let info = lookup(name);
        let id = self.node(format!("permission:{name}"), "permission", name, "catalogue", info.map(|i| i.capability.to_owned()));
        if let Some(i) = info {
            let resource = self.node(format!("resource:{}", i.resource), "resource", i.resource, "catalogue", None);
            self.edge(&id, &resource, "could_reach", EvidenceKind::Derived, EvidenceSource::RuleEngine, true, i.capability.to_owned());
        }
        id
    }
    fn host(&mut self, pattern: &str) -> String {
        let scope = HostScope::parse(pattern);
        let detail = match scope.breadth {
            ScopeBreadth::AllSites => "Every website",
            ScopeBreadth::BroadSuffix => "A group of unrelated domains",
            ScopeBreadth::DomainAndSubdomains => "One domain and its subdomains",
            ScopeBreadth::SingleHost => "One host",
            ScopeBreadth::Files => "Local files opened in the browser",
            ScopeBreadth::Local => "This computer",
            ScopeBreadth::BrowserPages => "Browser pages",
            ScopeBreadth::Unrecognized => "Pattern not understood",
        };
        self.node(format!("host:{}", scope.pattern), "host_scope", &scope.pattern, "catalogue", Some(detail.to_owned()))
    }

    fn installed(&mut self, e: &Extension) {
        use EvidenceKind::Observed;
        use EvidenceSource::BrowserApi;
        let id = self.node(
            format!("extension:{}", e.id),
            "extension",
            &e.name,
            "installed",
            Some(format!("Installed, version {}, {}", e.version, if e.enabled { "enabled" } else { "disabled" })),
        );
        let api = self.node("source:browser".into(), "evidence_source", "Browser extension list", "installed", None);
        self.edge(&api, &id, "reported", Observed, BrowserApi, false, "The browser listed this extension.".into());
        for p in e.permissions.iter().flatten() {
            let to = self.permission(p);
            self.edge(&id, &to, "granted", Observed, BrowserApi, false, format!("The browser reports \"{p}\" as granted."));
        }
        for h in e.host_permissions.iter().flatten() {
            let to = self.host(h);
            self.edge(&id, &to, "granted_site_access", Observed, BrowserApi, false, format!("The browser reports access to {h}."));
        }
    }

    fn package(&mut self, p: &Package, installed: &BTreeSet<&str>) {
        use EvidenceKind::{Declared, Derived, Indicator};
        use EvidenceSource::{PackageImport, RuleEngine};
        let label = p.manifest.as_ref().and_then(|m| m.name.clone()).unwrap_or_else(|| p.file_name.clone());
        let id = self.node(format!("package:{}", p.sha256), "package", &label, "imported", Some(format!("Imported file {}", p.file_name)));
        let file = self.node(format!("source:{}", p.sha256), "evidence_source", &p.file_name, "imported", None);
        self.edge(&file, &id, "reported", Declared, PackageImport, false, "You imported this file.".into());
        if let Some(m) = &p.manifest {
            for (names, relation, word) in
                [(&m.permissions.required, "declares", "requires"), (&m.permissions.optional, "may_request", "may later ask for")]
            {
                for n in names {
                    let to = self.permission(n);
                    self.edge(&id, &to, relation, Declared, PackageImport, false, format!("The manifest {word} \"{n}\"."));
                }
            }
            for (scopes, relation, word) in [
                (&m.hosts.required, "declares_site_access", "requires"),
                (&m.hosts.optional, "may_request_site_access", "may later ask for"),
            ] {
                for s in scopes {
                    let to = self.host(&s.pattern);
                    self.edge(&id, &to, relation, Declared, PackageImport, false, format!("The manifest {word} access to {}.", s.pattern));
                }
            }
            for c in &m.content_scripts {
                for s in &c.scripts {
                    let script = self.script(p, &id, s);
                    for h in &c.matches {
                        let to = self.host(&h.pattern);
                        self.edge(
                            &script,
                            &to,
                            "declared_to_run_on",
                            Declared,
                            PackageImport,
                            true,
                            format!("The manifest runs {s} on pages that match {}.", h.pattern),
                        );
                    }
                }
            }
            for s in m.background.iter().flat_map(|b| &b.files) {
                self.script(p, &id, s);
            }
            if let Some(claimed) = m.claimed_id.as_deref().filter(|c| installed.contains(c)) {
                self.edge(
                    &id,
                    &format!("extension:{claimed}"),
                    "claims_same_identifier",
                    Derived,
                    RuleEngine,
                    true,
                    "The file claims the identifier of an installed extension. This is not proof that they are the same.".into(),
                );
            }
        }
        for s in &p.scripts {
            for r in s.references.iter().filter(|r| r.category == Category::BrowserApi) {
                let script = self.script(p, &id, &s.file);
                let api = self.node(format!("api:{}", r.name), "browser_api", &r.name, "catalogue", None);
                self.edge(
                    &script,
                    &api,
                    "refers_to",
                    Indicator,
                    PackageImport,
                    true,
                    format!("{} is named at line {}. The code was not run.", r.name, r.line),
                );
                if let Some(ns) = crate::rules::needed_permission(&r.name) {
                    let to = self.permission(ns);
                    self.edge(&api, &to, "needs", Derived, RuleEngine, false, format!("This function belongs to the \"{ns}\" permission."));
                }
            }
        }
    }
    fn script(&mut self, p: &Package, package: &str, path: &str) -> String {
        let id = self.node(format!("script:{}:{path}", p.sha256), "script", path, "imported", None);
        self.edge(
            package,
            &id,
            "contains",
            EvidenceKind::Declared,
            EvidenceSource::PackageImport,
            false,
            format!("The package contains or names {path}."),
        );
        id
    }
}

#[must_use]
pub fn build(extensions: &[Extension], packages: &[Package], bounds: &Bounds) -> Graph {
    let mut b = Builder::default();
    for e in extensions {
        b.installed(e);
    }
    let ids: BTreeSet<&str> = extensions.iter().map(|e| e.id.as_str()).collect();
    for p in packages {
        b.package(p, &ids);
    }
    let mut limitations =
        vec![Limitation::new("possible_access", "Lines marked as possible show what could be reached. They do not show activity.")];
    let missing = extensions.iter().filter(|e| e.kind != "theme" && (e.permissions.is_none() || e.host_permissions.is_none())).count();
    if missing > 0 {
        limitations.push(Limitation::new(
            "fields_omitted",
            format!("{missing} extension(s) have no reported permissions, so their lines are missing."),
        ));
    }

    let (kept, cut) = select(&b, bounds);
    let mut edges: Vec<Edge> = b.edges.into_iter().filter(|e| kept.contains(&e.from) && kept.contains(&e.to)).collect();
    let truncated = cut || edges.len() > bounds.edges;
    edges.truncate(bounds.edges);
    if truncated {
        limitations.push(Limitation::new(
            "graph_truncated",
            "The graph is larger than the display limit. Choose one item or use a filter to see the rest.",
        ));
    }
    let nodes = b.nodes.into_values().filter(|n| kept.contains(&n.id)).collect();
    Graph { nodes, edges, truncated, limitations }
}

/// Breadth-first selection. Each node is visited once, so cycles end by themselves.
fn select(b: &Builder, bounds: &Bounds) -> (BTreeSet<String>, bool) {
    let mut near: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in &b.edges {
        near.entry(&e.from).or_default().push(&e.to);
        // Backwards, a permission or site leads to everything else that has it.
        if bounds.root.is_none_or(|r| !r.starts_with("extension:") && !r.starts_with("package:")) {
            near.entry(&e.to).or_default().push(&e.from);
        }
    }
    let mut kept = BTreeSet::new();
    let mut queue: VecDeque<(&str, usize)> = match bounds.root {
        Some(root) => b.nodes.get_key_value(root).map(|(k, _)| (k.as_str(), 0)).into_iter().collect(),
        None => {
            let mut all: Vec<&Node> = b.nodes.values().collect();
            all.sort_by_key(|n| !matches!(n.kind, "extension" | "package"));
            all.into_iter().map(|n| (n.id.as_str(), usize::MAX)).collect()
        }
    };
    let mut cut = false;
    while let Some((id, depth)) = queue.pop_front() {
        if kept.contains(id) {
            continue;
        }
        if kept.len() == bounds.nodes {
            cut = true;
            break;
        }
        kept.insert(id.to_owned());
        if depth < bounds.depth {
            // The shared source node would connect everything to everything.
            queue.extend(near.get(id).into_iter().flatten().filter(|n| !n.starts_with("source:")).map(|n| (*n, depth + 1)));
        }
    }
    (kept, cut)
}
