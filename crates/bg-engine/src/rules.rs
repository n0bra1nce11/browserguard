//! Built-in deterministic rules. A finding is a reason to look, with its evidence. It never
//! says that an extension did something.
use std::collections::HashSet;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::RULESET_VERSION;
use crate::evidence::{Confidence, Evidence, EvidenceKind, EvidenceSource, Limitation};
use crate::inventory::{Change, ChangeKind, Extension};
use crate::js::Category as Code;
use crate::package::{EntryStatus, PackageReport};
use crate::patterns::{HostScope, ScopeBreadth};
use crate::permissions::{PAGE_POWER, Severity, lookup};
use crate::policy::{Outcome, Policy, PolicyRule};
use crate::zip::EntryIssue;

const MAX_LISTED: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Nature {
    /// Normal for some extensions. Whether it is right depends on what the extension is for.
    ContextReview,
    /// A setting in the package that weakens its own protection.
    DeclaredWeakness,
    PolicyMismatch,
    ChangeNotice,
    CoverageGap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Subject {
    /// `extension` or `package`.
    pub kind: &'static str,
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    /// Changes when the evidence changes. A review or an exception applies to one fingerprint.
    pub fingerprint: String,
    pub rule_id: &'static str,
    pub ruleset_version: &'static str,
    pub title: String,
    pub severity: Severity,
    pub nature: Nature,
    pub subject: Subject,
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,
    pub limitations: Vec<String>,
    pub explanation: String,
    pub recommendation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exception: Option<String>,
}

struct Draft<'a> {
    rule: &'static str,
    title: &'a str,
    severity: Severity,
    nature: Nature,
    confidence: Confidence,
    evidence: Vec<Evidence>,
    limitation: &'a str,
    explanation: &'a str,
    recommendation: &'a str,
    /// Separates several findings of one rule for one subject.
    key: String,
    /// The complete values behind the finding. If empty, the evidence itself is used.
    facts: Vec<String>,
}

const MAX_EVIDENCE: usize = 50;
const MAX_STATEMENT: usize = 3900;

fn digest(parts: &[String]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn build(subject: &Subject, mut d: Draft) -> Finding {
    let id = digest(&[d.rule.to_owned(), subject.kind.to_owned(), subject.id.clone(), d.key]);
    let mut facts =
        if d.facts.is_empty() { d.evidence.iter().map(|e| format!("{:?}{:?}", e.statement, e.location)).collect() } else { d.facts };
    facts.sort_unstable();
    let mut limitations: Vec<String> = if d.limitation.is_empty() { Vec::new() } else { vec![d.limitation.to_owned()] };
    if d.evidence.len() > MAX_EVIDENCE {
        limitations.push(format!("Only the first {MAX_EVIDENCE} of {} places are listed.", d.evidence.len()));
        d.evidence.truncate(MAX_EVIDENCE);
    }
    for e in &mut d.evidence {
        if crate::text::units(&e.statement) > MAX_STATEMENT {
            e.statement = crate::text::clean(&e.statement, MAX_STATEMENT);
        }
    }
    Finding {
        id: format!("{}-{id}", d.rule),
        fingerprint: digest(&facts),
        rule_id: d.rule,
        ruleset_version: RULESET_VERSION,
        title: d.title.to_owned(),
        severity: d.severity,
        nature: d.nature,
        subject: subject.clone(),
        evidence: d.evidence,
        confidence: d.confidence,
        limitations,
        explanation: d.explanation.to_owned(),
        recommendation: d.recommendation.to_owned(),
        policy_id: None,
        exception: None,
    }
}

fn list<S: AsRef<str>>(items: &[S]) -> String {
    let shown: Vec<&str> = items.iter().take(MAX_LISTED).map(AsRef::as_ref).collect();
    let more = items.len().saturating_sub(MAX_LISTED);
    if more > 0 { format!("{} and {more} more", shown.join(", ")) } else { shown.join(", ") }
}

fn observed(statement: String) -> Evidence {
    Evidence::new(EvidenceKind::Observed, EvidenceSource::BrowserApi, statement)
}

/// Whether part of the manifest was left out of the result.
#[must_use]
pub fn partial(l: &Limitation) -> bool {
    matches!(l.code.as_str(), "list_truncated" | "unexpected_type")
}

const NOT_ACTIVITY: &str = "This shows what the browser allows, not what the extension did.";
const KEEP_OR_LIMIT: &str = "Check that this fits what the extension is for. If it does not, limit its site access in the browser's extension settings or remove it.";

/// Findings from what the browser reports about one extension.
fn installed(e: &Extension, out: &mut Vec<Finding>) {
    let subject = Subject { kind: "extension", id: e.id.clone(), name: e.name.clone() };
    let mut add = |d: Draft| {
        let mut f = build(&subject, d);
        if !e.enabled && f.nature == Nature::ContextReview {
            f.severity = f.severity.lowered();
            f.limitations.push("The extension is turned off. It cannot use this access until it is turned on again.".into());
        }
        out.push(f);
    };
    if e.kind == "theme" {
        return;
    }
    let (Some(permissions), Some(hosts)) = (&e.permissions, &e.host_permissions) else {
        let known = e.last_known.as_ref().map_or(String::new(), |k| {
            format!(" Before that it reported {} permission(s) and {} site pattern(s).", k.permissions.len(), k.host_permissions.len())
        });
        add(Draft {
            rule: "BG-COV-001",
            title: "Permissions are not reported",
            severity: Severity::Info,
            nature: Nature::CoverageGap,
            confidence: Confidence::High,
            evidence: vec![Evidence::new(
                EvidenceKind::Unknown,
                EvidenceSource::BrowserApi,
                format!("The browser did not report this item's permissions.{known}"),
            )],
            limitation: "No access rule could be checked for this item.",
            explanation: "Firefox leaves permissions out for disabled add-ons. Missing information does not mean that the item has no permissions.",
            recommendation: "Review its permissions in the browser's own extension page, or import its package.",
            key: String::new(),
            facts: vec!["not_reported".into()],
        });
        return;
    };
    let scopes: Vec<HostScope> = hosts.iter().map(|h| HostScope::parse(h)).collect();
    let with = |b: ScopeBreadth| scopes.iter().filter(|s| s.breadth == b).map(|s| s.pattern.clone()).collect::<Vec<_>>();
    let (all, broad, files) = (with(ScopeBreadth::AllSites), with(ScopeBreadth::BroadSuffix), with(ScopeBreadth::Files));
    let power: Vec<&String> = permissions.iter().filter(|p| PAGE_POWER.contains(&p.as_str())).collect();
    let has = |p: &str| permissions.iter().any(|x| x == p);

    if !all.is_empty() && !power.is_empty() {
        add(Draft {
            rule: "BG-CMB-001",
            title: "Can act on every website with sensitive permissions",
            severity: Severity::High,
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence: vec![
                observed(format!("Reported site access: {}.", list(&all))),
                observed(format!("Reported permissions: {}.", list(&power))),
            ],
            limitation: NOT_ACTIVITY,
            explanation: "Together, these could let the extension read or change content, cookies or requests on any site, including mail and banking. Password managers and content blockers often need this.",
            recommendation: KEEP_OR_LIMIT,
            key: String::new(),
            facts: all.iter().chain(power.iter().copied()).cloned().collect(),
        });
    } else if !all.is_empty() {
        add(Draft {
            rule: "BG-ACC-001",
            title: "Has access to every website",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence: vec![observed(format!("Reported site access: {}.", list(&all)))],
            limitation: NOT_ACTIVITY,
            explanation: "The extension could interact with any site you open.",
            recommendation: KEEP_OR_LIMIT,
            key: String::new(),
            facts: all.clone(),
        });
    } else if !broad.is_empty() {
        add(Draft {
            rule: "BG-ACC-002",
            title: "Has access to a whole group of domains",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: vec![observed(format!("Reported site access: {}.", list(&broad)))],
            limitation: "The list of shared domain endings is short, so other wide patterns may not be marked.",
            explanation: "A pattern that ends in a shared domain ending covers sites from many unrelated owners.",
            recommendation: KEEP_OR_LIMIT,
            key: String::new(),
            facts: broad.clone(),
        });
    }
    if !files.is_empty() {
        add(Draft {
            rule: "BG-ACC-003",
            title: "Has access to local file pages",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: vec![observed(format!("Reported site access: {}.", list(&files)))],
            limitation: "Browsers also need a separate switch for file access, and it is not reported here.",
            explanation: "The extension could read files that you open in the browser.",
            recommendation: "Turn off file access for this extension unless you use it on local files.",
            key: String::new(),
            facts: files.clone(),
        });
    }
    let sensitive: Vec<&String> = permissions
        .iter()
        .filter(|p| {
            lookup(p).is_some_and(|i| i.sensitivity == Severity::High)
                && !(!all.is_empty() && PAGE_POWER.contains(&p.as_str()) && p.as_str() != "debugger")
        })
        .collect();
    if !sensitive.is_empty() {
        let mut evidence = vec![observed(format!("Reported permissions: {}.", list(&sensitive)))];
        evidence.extend(
            sensitive
                .iter()
                .take(MAX_LISTED)
                .filter_map(|p| lookup(p))
                .map(|i| Evidence::new(EvidenceKind::Derived, EvidenceSource::RuleEngine, format!("{}: {}", i.name, i.capability))),
        );
        add(Draft {
            rule: "BG-PRM-001",
            title: "Holds sensitive permissions",
            severity: if has("debugger") || has("proxy") || has("nativeMessaging") { Severity::High } else { Severity::Medium },
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence,
            limitation: NOT_ACTIVITY,
            explanation: "These permissions reach private data, traffic, devices or programs outside the browser.",
            recommendation: "Keep the extension only if you use the feature that needs each permission.",
            key: String::new(),
            facts: sensitive.iter().map(|p| (*p).clone()).collect(),
        });
    }
    let unknown: Vec<&String> = permissions.iter().filter(|p| lookup(p).is_none()).collect();
    if !unknown.is_empty() {
        add(Draft {
            rule: "BG-COV-002",
            title: "Holds permissions that BrowserGuard does not know",
            severity: Severity::Info,
            nature: Nature::CoverageGap,
            confidence: Confidence::High,
            evidence: vec![Evidence::new(
                EvidenceKind::Unknown,
                EvidenceSource::BrowserApi,
                format!("Not in the permission catalogue: {}.", list(&unknown)),
            )],
            limitation: "The effect of these permissions was not assessed.",
            explanation: "New or uncommon permissions may be missing from the catalogue.",
            recommendation: "Look the permission up in the browser's developer documentation.",
            key: String::new(),
            facts: unknown.iter().map(|p| (*p).clone()).collect(),
        });
    }
    match e.install_type.as_deref() {
        Some("sideload") => add(Draft {
            rule: "BG-INS-001",
            title: "Was installed by other software",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence: vec![observed("The browser reports the installation type \"sideload\".".into())],
            limitation: "The browser does not report which program installed it.",
            explanation: "A program on this computer added the extension. Some security and office products do this.",
            recommendation: "Check that you know the program that added it.",
            key: String::new(),
            facts: Vec::new(),
        }),
        Some("development") if !e.is_self => add(Draft {
            rule: "BG-INS-002",
            title: "Runs from a developer installation",
            severity: Severity::Low,
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence: vec![observed("The browser reports the installation type \"development\".".into())],
            limitation: "",
            explanation: "The extension was loaded from a folder or temporarily, so no store has reviewed this copy.",
            recommendation: "Remove it if you are not developing or testing it.",
            key: String::new(),
            facts: Vec::new(),
        }),
        _ => {}
    }
    if let Some(origin) = &e.update_origin
        && ![
            "https://clients2.google.com",
            "https://edge.microsoft.com",
            "https://versioncheck.addons.mozilla.org",
            "https://extension-updates.opera.com",
            "https://extensionupdater.brave.com",
        ]
        .contains(&origin.as_str())
    {
        add(Draft {
            rule: "BG-INS-003",
            title: "Gets updates from outside a known store",
            severity: Severity::Low,
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: vec![observed(format!("Reported update address: {origin}."))],
            limitation: "BrowserGuard did not contact this address.",
            explanation: "Whoever controls the address can publish new versions without a store review.",
            recommendation: "Check that the address belongs to the publisher you expect.",
            key: origin.clone(),
            facts: Vec::new(),
        });
    }
    if e.disabled_reason.as_deref() == Some("permissions_increase") {
        add(Draft {
            rule: "BG-PRM-002",
            title: "Was turned off because it asks for more access",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence: vec![observed("The browser reports the reason \"permissions_increase\".".into())],
            limitation: "The browser does not report which new permissions are requested.",
            explanation: "An update wants permissions that you have not accepted.",
            recommendation: "Read the browser's permission prompt before you turn it on again.",
            key: e.version.clone(),
            facts: Vec::new(),
        });
    }
}

fn changed(c: &Change, out: &mut Vec<Finding>) {
    let subject = Subject { kind: "extension", id: c.extension_id.clone(), name: c.name.clone() };
    let versions =
        format!("{}>{}@{}", c.from_version.as_deref().unwrap_or(""), c.to_version.as_deref().unwrap_or(""), c.at.unwrap_or_default());
    let mut evidence = vec![Evidence::new(EvidenceKind::Observed, c.source, c.statement.clone())];
    let wide = c.added_hosts.iter().any(|h| HostScope::parse(h).breadth >= ScopeBreadth::Files);
    let strong = c.added_permissions.iter().any(|p| lookup(p).is_some_and(|i| i.sensitivity == Severity::High));
    if !c.added_permissions.is_empty() {
        evidence.push(Evidence::new(EvidenceKind::Observed, c.source, format!("New permissions: {}.", list(&c.added_permissions))));
    }
    if !c.added_hosts.is_empty() {
        evidence.push(Evidence::new(EvidenceKind::Observed, c.source, format!("New site access: {}.", list(&c.added_hosts))));
    }
    let (rule, title, severity, explanation, recommendation) = match c.kind {
        ChangeKind::Installed => {
            ("BG-CHG-001", "A new extension appeared", Severity::Low, "It was not in the previous list.", "Check that you installed it.")
        }
        ChangeKind::VersionChanged => (
            "BG-CHG-002",
            "The extension was updated",
            Severity::Info,
            "Updates can change what an extension does without changing its permissions.",
            "Import both package versions if you want to compare their code.",
        ),
        ChangeKind::PermissionsExpanded => (
            "BG-CHG-003",
            "The extension gained access",
            if wide || strong { Severity::High } else { Severity::Medium },
            "It now holds access that it did not have before. You may have granted it yourself.",
            "Check that you expected this. If not, limit or remove the extension.",
        ),
        ChangeKind::Enabled => (
            "BG-CHG-004",
            "The extension was turned on",
            Severity::Info,
            "Its state changed since the previous list.",
            "Check that you expected this.",
        ),
        ChangeKind::Disabled => (
            "BG-CHG-005",
            "The extension was turned off",
            Severity::Info,
            "Its state changed since the previous list. You, the browser or an administrator may have done this.",
            "Check that you expected this, above all for a security extension.",
        ),
        ChangeKind::NoLongerReported | ChangeKind::Removed | ChangeKind::PermissionsReduced => return,
    };
    out.push(build(
        &subject,
        Draft {
            rule,
            title,
            severity,
            nature: Nature::ChangeNotice,
            confidence: c.confidence,
            evidence,
            limitation: "The browser does not report who or what made the change.",
            explanation,
            recommendation,
            key: format!("{versions}|{}|{}", c.added_permissions.join(","), c.added_hosts.join(",")),
            facts: Vec::new(),
        },
    ));
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyResult {
    pub policy_id: String,
    pub rule_id: String,
    pub mismatches: usize,
    /// Mismatches that an exception covers.
    pub excepted: usize,
    pub passes: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub ruleset_version: &'static str,
    pub findings: Vec<Finding>,
    pub policy_results: Vec<PolicyResult>,
    /// Policies that were not applied, with the reason.
    pub policy_problems: Vec<PolicyProblem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyProblem {
    pub policy_id: String,
    pub message: String,
}

fn sort(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    findings.dedup_by(|a, b| a.id == b.id);
}

fn mismatch(policy: &Policy, rule: &PolicyRule, subject: Subject, statement: String, facts: Vec<String>) -> Finding {
    let mut f = build(
        &subject,
        Draft {
            rule: "POLICY",
            title: &format!("Does not match the policy \"{}\"", crate::text::clean(&policy.name, 80)),
            severity: rule.severity,
            nature: Nature::PolicyMismatch,
            confidence: Confidence::High,
            evidence: vec![
                Evidence::new(EvidenceKind::Derived, EvidenceSource::Policy, statement).at(format!("{}/{}", policy.id, rule.id)),
            ],
            limitation: "Policies are advice. BrowserGuard does not change or block the extension.",
            explanation: "You wrote a rule that this extension does not meet.",
            recommendation: "Change the extension, change the policy, or record an exception with a reason.",
            key: format!("{}/{}", policy.id, rule.id),
            facts,
        },
    );
    f.policy_id = Some(policy.id.clone());
    f.exception = policy.exception(&rule.id, &subject.id, &f.fingerprint).map(str::to_owned);
    f
}

#[must_use]
pub fn assess(extensions: &[Extension], changes: &[Change], policies: &[Policy]) -> Assessment {
    let mut findings = Vec::new();
    for e in extensions.iter().filter(|e| !e.is_self) {
        installed(e, &mut findings);
    }
    for c in changes {
        if extensions.iter().any(|e| e.id == c.extension_id && !e.is_self) {
            changed(c, &mut findings);
        }
    }
    let mut policy_results = Vec::new();
    for policy in policies.iter().filter(|p| p.enabled) {
        for rule in &policy.rules {
            let mut result =
                PolicyResult { policy_id: policy.id.clone(), rule_id: rule.id.clone(), mismatches: 0, excepted: 0, passes: 0, unknown: 0 };
            let mut take = |outcome: Outcome, id: &str, name: &str| match outcome {
                Outcome::NotApplicable => {}
                Outcome::Pass => result.passes += 1,
                Outcome::Unknown => result.unknown += 1,
                Outcome::Mismatch(statement, facts) => {
                    let f =
                        mismatch(policy, rule, Subject { kind: "extension", id: id.to_owned(), name: name.to_owned() }, statement, facts);
                    if f.exception.is_some() {
                        result.excepted += 1;
                    } else {
                        result.mismatches += 1;
                    }
                    findings.push(f);
                }
            };
            for e in extensions {
                take(rule.when.evaluate(e, changes), &e.id, &e.name);
            }
            let mut gone = HashSet::new();
            for c in changes.iter().filter(|c| !extensions.iter().any(|e| e.id == c.extension_id)) {
                if gone.insert(&c.extension_id)
                    && let Some(outcome) = rule.when.changed(&c.extension_id, changes)
                {
                    take(outcome, &c.extension_id, &c.name);
                }
            }
            policy_results.push(result);
        }
    }
    sort(&mut findings);
    Assessment { ruleset_version: RULESET_VERSION, findings, policy_results, policy_problems: Vec::new() }
}

/// API namespaces that need a permission with the same name before they work.
const GATED: [&str; 24] = [
    "alarms",
    "bookmarks",
    "browsingData",
    "contentSettings",
    "contextMenus",
    "cookies",
    "debugger",
    "declarativeNetRequest",
    "downloads",
    "history",
    "identity",
    "idle",
    "management",
    "notifications",
    "pageCapture",
    "power",
    "privacy",
    "proxy",
    "scripting",
    "sessions",
    "tabCapture",
    "topSites",
    "webNavigation",
    "webRequest",
];

/// The permission that a function needs, if it is one of the gated namespaces.
#[must_use]
pub fn needed_permission(function: &str) -> Option<&'static str> {
    if ["management.getSelf", "management.uninstallSelf"].iter().any(|free| function.starts_with(free)) {
        return None;
    }
    GATED.iter().find(|n| function.split('.').next() == Some(**n)).copied()
}

/// Findings from an imported package. They describe the file, not an installed extension.
#[must_use]
pub fn package_findings(p: &PackageReport) -> Vec<Finding> {
    let name = p.manifest.as_ref().and_then(|m| m.name.clone()).unwrap_or_else(|| p.file_name.clone());
    let subject = Subject { kind: "package", id: p.sha256.clone(), name };
    let mut out = Vec::new();
    let mut add = |d: Draft| out.push(build(&subject, d));
    let declared = |s: String, at: &str| Evidence::new(EvidenceKind::Declared, EvidenceSource::PackageImport, s).at(at);
    let code = |wanted: Code| {
        let mut all = Vec::new();
        for s in &p.scripts {
            for r in s.references.iter().filter(|r| r.category == wanted) {
                let origin = r.origin.as_ref().map_or(String::new(), |o| format!(" ({o})"));
                let times = if r.count > 1 { format!(", {} times", r.count) } else { String::new() };
                all.push(
                    Evidence::new(EvidenceKind::Indicator, EvidenceSource::PackageImport, format!("{}{origin}{times}", r.name))
                        .at(format!("{}:{}:{}", s.file, r.line, r.column)),
                );
            }
        }
        all
    };
    const STATIC: &str = "Found by reading the code. It may never run, or may run only in special cases.";

    if let Some(m) = &p.manifest {
        let wide =
            |s: &[HostScope]| s.iter().filter(|h| h.breadth >= ScopeBreadth::BroadSuffix).map(|h| h.pattern.clone()).collect::<Vec<_>>();
        let hosts = wide(&m.hosts.required);
        let scripts: Vec<String> = m.content_scripts.iter().flat_map(|c| wide(&c.matches)).collect();
        let everywhere = m.hosts.required.iter().any(|h| h.breadth == ScopeBreadth::AllSites);
        let power: Vec<&String> = m.permissions.required.iter().filter(|x| PAGE_POWER.contains(&x.as_str())).collect();
        let sensitive: Vec<&String> = m
            .permissions
            .required
            .iter()
            .filter(|x| {
                lookup(x).is_some_and(|i| i.sensitivity == Severity::High) && !(everywhere && power.contains(x) && *x != "debugger")
            })
            .collect();
        if !sensitive.is_empty() {
            let strongest = sensitive.iter().any(|x| matches!(x.as_str(), "debugger" | "proxy" | "nativeMessaging"));
            add(Draft {
                rule: "BG-PKG-015",
                title: "Requires sensitive permissions",
                severity: if strongest { Severity::High } else { Severity::Medium },
                nature: Nature::ContextReview,
                confidence: Confidence::High,
                evidence: vec![declared(format!("Required permissions: {}.", list(&sensitive)), "permissions")],
                limitation: "The manifest states what the package asks for, not how it is used.",
                explanation: "The browser grants these at installation. They reach private data, traffic, devices or programs outside the browser.",
                recommendation: "Install it only if you need the feature behind each permission.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
        if everywhere && !power.is_empty() {
            add(Draft {
                rule: "BG-PKG-016",
                title: "Asks to act on every website with sensitive permissions",
                severity: Severity::High,
                nature: Nature::ContextReview,
                confidence: Confidence::High,
                evidence: vec![
                    declared(format!("Requires site access: {}.", list(&hosts)), "host_permissions"),
                    declared(format!("Required permissions: {}.", list(&power)), "permissions"),
                ],
                limitation: "The manifest states what the package asks for. You may be able to limit it after installation.",
                explanation: "Together, these could let the extension read or change content, cookies or requests on any site. Password managers and content blockers often need this.",
                recommendation: "Check that the purpose of the extension needs this.",
                key: String::new(),
                facts: Vec::new(),
            });
        } else if !hosts.is_empty() || !scripts.is_empty() {
            let mut evidence = Vec::new();
            if !hosts.is_empty() {
                evidence.push(declared(format!("Requires site access: {}.", list(&hosts)), "host_permissions"));
            }
            if !scripts.is_empty() {
                evidence.push(declared(format!("Runs content scripts on: {}.", list(&scripts)), "content_scripts"));
            }
            add(Draft {
                rule: "BG-PKG-001",
                title: "Asks for very wide site access",
                severity: Severity::Medium,
                nature: Nature::ContextReview,
                confidence: Confidence::High,
                evidence,
                limitation: "The manifest states what the package asks for. You may be able to limit it after installation.",
                explanation: "The package could interact with sites from many unrelated owners.",
                recommendation: "Check that the purpose of the extension needs this.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
        if let Some(e) = &m.external {
            let open: Vec<String> = wide(&e.matches);
            if e.any_extension || !open.is_empty() {
                let what = if e.any_extension { "any other extension".to_owned() } else { list(&open) };
                add(Draft {
                    rule: "BG-PKG-004",
                    title: "Accepts messages from outside",
                    severity: Severity::Medium,
                    nature: Nature::DeclaredWeakness,
                    confidence: Confidence::High,
                    evidence: vec![declared(format!("Can be contacted by {what}."), "externally_connectable")],
                    limitation: "Whether the messages are checked is not known from the manifest.",
                    explanation: "Outside senders can reach the extension's message handler, so mistakes there are easier to abuse.",
                    recommendation: "If you maintain this extension, name the exact senders.",
                    key: String::new(),
                    facts: Vec::new(),
                });
            }
        }
        let exposed: Vec<String> = m
            .web_accessible
            .iter()
            .filter(|w| !wide(&w.matches).is_empty() && w.resources.iter().any(|r| r.contains('*')))
            .flat_map(|w| w.resources.clone())
            .filter(|r| r.contains('*'))
            .collect();
        if !exposed.is_empty() {
            add(Draft {
                rule: "BG-PKG-005",
                title: "Lets every site load many of its files",
                severity: Severity::Low,
                nature: Nature::DeclaredWeakness,
                confidence: Confidence::High,
                evidence: vec![declared(format!("Files open to all sites: {}.", list(&exposed)), "web_accessible_resources")],
                limitation: "",
                explanation: "Sites can detect the extension, and pages inside it can be framed or loaded by any site.",
                recommendation: "If you maintain this extension, list only the files that sites need.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
        if let Some(c) = &m.csp
            && (c.allows_eval || c.allows_inline || !c.remote_script_origins.is_empty())
        {
            let mut parts = Vec::new();
            if c.allows_eval {
                parts.push("text run as code".to_owned());
            }
            if c.allows_inline {
                parts.push("inline scripts".to_owned());
            }
            if !c.remote_script_origins.is_empty() {
                parts.push(format!("scripts from {}", list(&c.remote_script_origins)));
            }
            add(Draft {
                rule: "BG-PKG-006",
                title: "Has a weak content security policy",
                severity: Severity::Medium,
                nature: Nature::DeclaredWeakness,
                confidence: Confidence::High,
                evidence: vec![declared(format!("The policy allows {}.", list(&parts)), "content_security_policy")],
                limitation: "Current browsers reject some of these settings for Manifest V3.",
                explanation: "The policy is the main barrier against injected code in extension pages.",
                recommendation: "If you maintain this extension, allow only packaged scripts.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
        let optional: Vec<&String> =
            m.permissions.optional.iter().filter(|x| lookup(x).is_some_and(|i| i.sensitivity == Severity::High)).collect();
        if !optional.is_empty() {
            add(Draft {
                rule: "BG-PKG-007",
                title: "May ask for sensitive permissions later",
                severity: Severity::Info,
                nature: Nature::ContextReview,
                confidence: Confidence::High,
                evidence: vec![declared(format!("Optional permissions: {}.", list(&optional)), "optional_permissions")],
                limitation: "The browser asks you before it grants most optional permissions.",
                explanation: "These are not granted at installation.",
                recommendation: "Read each prompt before you accept it.",
                key: String::new(),
                facts: Vec::new(),
            });
        }

        // Compare declared permissions with API references in the parsed code.
        let used = |ns: &str| {
            p.scripts
                .iter()
                .flat_map(|s| s.references.iter().map(move |r| (s, r)))
                .find(|(_, r)| r.category == Code::BrowserApi && needed_permission(&r.name) == Some(ns))
        };
        let has = |n: &str| {
            m.permissions.required.iter().chain(&m.permissions.optional).any(|x| {
                x.split('.').next() == Some(n)
                    || (n == "contextMenus" && x == "menus")
                    || (n == "declarativeNetRequest" && x.starts_with(n))
            })
        };
        let undeclared: Vec<Evidence> = GATED
            .iter()
            .filter(|n| !has(n))
            .filter_map(|n| used(n))
            .map(|(s, r)| {
                Evidence::new(
                    EvidenceKind::Conflicting,
                    EvidenceSource::PackageImport,
                    format!("{} is referenced but its permission is not declared.", r.name),
                )
                .at(format!("{}:{}:{}", s.file, r.line, r.column))
            })
            .collect();
        if !undeclared.is_empty() {
            add(Draft {
                rule: "BG-PKG-012",
                title: "Refers to browser functions without the matching permission",
                severity: Severity::Info,
                nature: Nature::ContextReview,
                confidence: Confidence::Medium,
                evidence: undeclared,
                limitation: "Shared libraries often contain code for permissions that the package does not use.",
                explanation: "The browser refuses these calls unless the permission is granted.",
                recommendation: "Watch for a later version that asks for these permissions.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
        let all_parsed = !p.scripts.is_empty()
            && p.scripts.iter().all(|s| s.parsed)
            && p.entries.iter().all(|e| matches!(e.status, EntryStatus::Analyzed | EntryStatus::NoScript | EntryStatus::Directory));
        let unused: Vec<&String> = m
            .permissions
            .required
            .iter()
            .filter(|x| GATED.contains(&x.as_str()) && lookup(x).is_some_and(|i| i.sensitivity >= Severity::Medium) && used(x).is_none())
            .collect();
        let computed = p.scripts.iter().any(|s| s.references.iter().any(|r| r.name == crate::js::COMPUTED));
        if all_parsed && !computed && !unused.is_empty() {
            add(Draft {
                rule: "BG-PKG-013",
                title: "May ask for more than it uses",
                severity: Severity::Low,
                nature: Nature::ContextReview,
                confidence: Confidence::Low,
                evidence: vec![Evidence::new(
                    EvidenceKind::Derived,
                    EvidenceSource::RuleEngine,
                    format!("Declared, but no direct reference was found: {}.", list(&unused)),
                )],
                limitation: "Functions reached through another variable, or in a file that was not recognized as a script, are missing here, so this can be wrong.",
                explanation: "A permission that is not needed adds risk without benefit.",
                recommendation: "Ask the publisher why the permission is needed.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
        let duplicates: Vec<Evidence> = m.evidence.iter().filter(|e| e.kind == EvidenceKind::Conflicting).cloned().collect();
        if !duplicates.is_empty() {
            add(Draft {
                rule: "BG-PKG-011",
                title: "The manifest contradicts itself",
                severity: Severity::Medium,
                nature: Nature::ContextReview,
                confidence: Confidence::High,
                evidence: duplicates,
                limitation: "",
                explanation: "When a key appears twice, programs can disagree on which value counts.",
                recommendation: "Treat the package with care until the publisher explains it.",
                key: String::new(),
                facts: Vec::new(),
            });
        }
    }

    let mut remote = code(Code::RemoteCode);
    remote.extend(p.html.iter().flat_map(|h| {
        h.remote_scripts.iter().map(|o| {
            Evidence::new(EvidenceKind::Indicator, EvidenceSource::PackageImport, format!("script tag from {o}")).at(h.file.clone())
        })
    }));
    if !remote.is_empty() {
        add(Draft {
            rule: "BG-PKG-002",
            title: "Refers to code from remote addresses",
            severity: Severity::High,
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: remote,
            limitation: STATIC,
            explanation: "Remote code can change after a store review. Manifest V3 stores do not allow it, and browsers block most forms of it.",
            recommendation: "Ask the publisher what is loaded and why it is not in the package.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    let dynamic = code(Code::DynamicExecution);
    if !dynamic.is_empty() {
        let text_as_code = dynamic.iter().any(|e| !e.statement.starts_with("WebAssembly"));
        add(Draft {
            rule: "BG-PKG-003",
            title: "Can build or load code while running",
            severity: if text_as_code { Severity::Medium } else { Severity::Low },
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: dynamic,
            limitation: STATIC,
            explanation: "Code made at run time cannot be reviewed in the package. Libraries often include such calls for old browsers.",
            recommendation: "Look at the listed places to see where the text or module comes from.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    let obfuscated = code(Code::Obfuscation);
    if !obfuscated.is_empty() {
        add(Draft {
            rule: "BG-PKG-008",
            title: "Contains code that is hard to read",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::Low,
            evidence: obfuscated,
            limitation: "Build tools, fonts and packed data can look the same.",
            explanation: "Hidden meaning makes review harder. It is an indicator, not proof of a problem.",
            recommendation: "Ask the publisher for the source code or the build steps.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    let mut network = code(Code::Network);
    network.extend(code(Code::UrlLiteral));
    if !network.is_empty() {
        add(Draft {
            rule: "BG-PKG-009",
            title: "Contains references to outside communication",
            severity: Severity::Info,
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: network,
            limitation: "No address was contacted. What would be sent is not known.",
            explanation: "Most extensions talk to a server. The list shows hosts named in the code.",
            recommendation: "Check that the hosts belong to services you expect.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    let unsafe_names: Vec<Evidence> = p
        .entries
        .iter()
        .filter(|e| {
            e.issues.iter().any(|i| !matches!(i, EntryIssue::TooLarge | EntryIssue::UnsupportedCompression | EntryIssue::CaseCollision))
        })
        .map(|e| {
            let issues: Vec<String> = e
                .issues
                .iter()
                .filter_map(|i| serde_json::to_value(i).ok().and_then(|v| v.as_str().map(|s| s.replace('_', " "))))
                .collect();
            Evidence::new(EvidenceKind::Indicator, EvidenceSource::PackageImport, issues.join(", ")).at(e.name.clone())
        })
        .collect();
    if !unsafe_names.is_empty() {
        add(Draft {
            rule: "BG-PKG-010",
            title: "Has unusual archive records",
            severity: Severity::High,
            nature: Nature::ContextReview,
            confidence: Confidence::High,
            evidence: unsafe_names,
            limitation: "The affected files were not read.",
            explanation: "Normal packaging tools do not create such records. They can make programs see different contents.",
            recommendation: "Do not install this file. Get the package from its official source.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    let programs: Vec<Evidence> = p
        .entries
        .iter()
        .filter(|e| matches!(e.file_type, "program" | "archive"))
        .map(|e| Evidence::new(EvidenceKind::Indicator, EvidenceSource::PackageImport, format!("{} file", e.file_type)).at(e.name.clone()))
        .collect();
    if !programs.is_empty() {
        add(Draft {
            rule: "BG-PKG-014",
            title: "Contains programs or nested archives",
            severity: Severity::Medium,
            nature: Nature::ContextReview,
            confidence: Confidence::Medium,
            evidence: programs,
            limitation: "These files were not opened.",
            explanation: "Extensions rarely need them.",
            recommendation: "Ask the publisher what they are for.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    let shortened = p.manifest.as_ref().is_some_and(|m| m.limitations.iter().any(partial));
    if !p.complete && (p.format != "manifest" || shortened) {
        let evidence = p
            .limitations
            .iter()
            .chain(p.manifest.iter().flat_map(|m| m.limitations.iter().filter(|l| partial(l))))
            .filter(|l| !matches!(l.code.as_str(), "static_only" | "signature_not_verified"))
            .map(|l| Evidence::new(EvidenceKind::Unknown, EvidenceSource::PackageImport, l.detail.clone()))
            .collect();
        add(Draft {
            rule: "BG-COV-003",
            title: "The package was not fully analyzed",
            severity: Severity::Info,
            nature: Nature::CoverageGap,
            confidence: Confidence::High,
            evidence,
            limitation: "Other findings may be missing.",
            explanation: "Part of the package was outside the limits or could not be read.",
            recommendation: "Treat the result as partial.",
            key: String::new(),
            facts: Vec::new(),
        });
    }
    sort(&mut out);
    out
}
