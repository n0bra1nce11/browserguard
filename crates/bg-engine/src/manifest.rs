//! Manifest intelligence: turns an untrusted manifest into declared evidence.
use serde::Serialize;
use serde_json::{Map, Value};

use crate::evidence::{EngineError, Evidence, EvidenceKind, EvidenceSource, Limitation};
use crate::json::{JsonIssue, parse_document};
use crate::limits::Limits;
use crate::patterns::{HostScope, ScopeBreadth};
use crate::permissions::lookup;
use crate::text::{clean, label, origin_only};

const MAX_ITEMS: usize = 1000;
const MAX_SCRIPTS: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Split<T> {
    pub required: Vec<T>,
    pub optional: Vec<T>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContentScript {
    pub matches: Vec<HostScope>,
    pub exclude_matches: Vec<String>,
    pub scripts: Vec<String>,
    pub styles: Vec<String>,
    pub all_frames: bool,
    pub main_world: bool,
    pub match_origin_as_fallback: bool,
    pub run_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Background {
    /// `service_worker`, `scripts` or `page`.
    pub kind: String,
    pub files: Vec<String>,
    pub persistent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAccessible {
    pub resources: Vec<String>,
    pub matches: Vec<HostScope>,
    pub extension_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalMessaging {
    pub matches: Vec<HostScope>,
    pub extension_ids: Vec<String>,
    pub any_extension: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Csp {
    pub allows_eval: bool,
    pub allows_wasm: bool,
    pub allows_inline: bool,
    pub remote_script_origins: Vec<String>,
    pub has_sandbox_policy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestReport {
    pub manifest_version: Option<u64>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    /// Identifier the file claims. It is not proof of identity.
    pub claimed_id: Option<String>,
    pub has_public_key: bool,
    pub permissions: Split<String>,
    pub hosts: Split<HostScope>,
    pub content_scripts: Vec<ContentScript>,
    pub background: Option<Background>,
    pub web_accessible: Vec<WebAccessible>,
    pub external: Option<ExternalMessaging>,
    pub csp: Option<Csp>,
    pub update_origin: Option<String>,
    pub resource_references: Vec<String>,
    pub unsupported_keys: Vec<String>,
    pub evidence: Vec<Evidence>,
    pub limitations: Vec<Limitation>,
}

/// Manifest keys that are understood or known to carry no access meaning.
const KNOWN_KEYS: &[&str] = &[
    "manifest_version",
    "name",
    "version",
    "version_name",
    "description",
    "short_name",
    "author",
    "developer",
    "homepage_url",
    "icons",
    "default_locale",
    "permissions",
    "optional_permissions",
    "host_permissions",
    "optional_host_permissions",
    "content_scripts",
    "background",
    "web_accessible_resources",
    "externally_connectable",
    "content_security_policy",
    "key",
    "update_url",
    "action",
    "browser_action",
    "page_action",
    "options_ui",
    "options_page",
    "devtools_page",
    "chrome_url_overrides",
    "commands",
    "omnibox",
    "minimum_chrome_version",
    "browser_specific_settings",
    "applications",
    "incognito",
    "offline_enabled",
    "sandbox",
    "side_panel",
    "sidebar_action",
    "declarative_net_request",
    "storage",
    "oauth2",
    "cross_origin_embedder_policy",
    "cross_origin_opener_policy",
    "theme",
];

struct Reader<'l> {
    limitations: Vec<Limitation>,
    limits: &'l Limits,
}

impl Reader<'_> {
    fn unexpected(&mut self, key: &str) {
        self.limitations
            .push(Limitation::new("unexpected_type", format!("\"{}\" has an unexpected type and was not interpreted.", label(key))));
    }
    fn text(&mut self, map: &Map<String, Value>, key: &str, max: usize) -> Option<String> {
        match map.get(key) {
            None => None,
            Some(Value::String(s)) => Some(clean(s, max)),
            Some(_) => {
                self.unexpected(key);
                None
            }
        }
    }
    fn flag(&mut self, map: &Map<String, Value>, key: &str) -> bool {
        match map.get(key) {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                self.unexpected(key);
                false
            }
        }
    }
    fn strings(&mut self, map: &Map<String, Value>, key: &str) -> Vec<String> {
        let Some(value) = map.get(key) else { return Vec::new() };
        let Value::Array(items) = value else {
            self.unexpected(key);
            return Vec::new();
        };
        if items.len() > MAX_ITEMS - 100 {
            self.limitations.push(Limitation::new(
                "list_truncated",
                format!("Only the first {} values of \"{}\" and the important ones after them were read.", MAX_ITEMS - 100, label(key)),
            ));
        }
        let mut out = Vec::new();
        let mut skipped = false;
        // Wide patterns and known permissions stay, even at the end of a very long list.
        let wide = |v: &&Value| v.as_str().is_some_and(|s| HostScope::parse(s).breadth >= ScopeBreadth::Files || lookup(s).is_some());
        for item in items.iter().take(MAX_ITEMS - 100).chain(items.iter().skip(MAX_ITEMS - 100).filter(wide)).take(MAX_ITEMS) {
            match item {
                Value::String(s) => out.push(clean(s, self.limits.max_name_bytes)),
                _ => skipped = true,
            }
        }
        if skipped {
            self.unexpected(key);
        }
        out
    }
    fn scopes(&mut self, map: &Map<String, Value>, key: &str) -> Vec<HostScope> {
        unique_scopes(self.strings(map, key).iter().map(|s| HostScope::parse(s)).collect())
    }
}

fn unique_scopes(mut scopes: Vec<HostScope>) -> Vec<HostScope> {
    scopes.sort_by(|a, b| b.breadth.cmp(&a.breadth).then_with(|| a.pattern.cmp(&b.pattern)));
    scopes.dedup();
    scopes
}

fn split_hosts(values: Vec<String>) -> (Vec<String>, Vec<HostScope>) {
    let (hosts, mut names): (Vec<_>, Vec<_>) = values.into_iter().partition(|v| HostScope::looks_like_pattern(v));
    names.sort();
    names.dedup();
    (names, hosts.iter().map(|h| HostScope::parse(h)).collect())
}

/// Parses and normalizes a manifest. Nothing referenced by it is fetched.
pub fn analyze(text: &str, limits: &Limits) -> Result<ManifestReport, EngineError> {
    let document = parse_document(text, limits)?;
    let Value::Object(map) = &document.value else {
        return Err(EngineError::new("manifest_not_object", "A manifest must be a JSON object."));
    };
    let mut r = Reader { limitations: Vec::new(), limits };
    let mut evidence = Vec::new();
    for issue in &document.issues {
        match issue {
            JsonIssue::DuplicateKey(key) => evidence.push(Evidence::new(
                EvidenceKind::Conflicting,
                EvidenceSource::ManifestImport,
                format!("The key \"{key}\" appears more than once. The last value was used."),
            )),
            JsonIssue::CommentsPresent => {
                r.limitations.push(Limitation::new("comments_removed", "Comments were removed before reading the file."))
            }
        }
    }

    let manifest_version = match map.get("manifest_version") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(_) => {
            r.unexpected("manifest_version");
            None
        }
        None => None,
    };
    if !matches!(manifest_version, Some(2 | 3)) {
        r.limitations.push(Limitation::new(
            "manifest_version_unknown",
            "The manifest version is missing or not 2 or 3, so some declarations may be misread.",
        ));
    }

    let (required, mut required_hosts) = split_hosts(r.strings(map, "permissions"));
    let (optional, mut optional_hosts) = split_hosts(r.strings(map, "optional_permissions"));
    let separate = r.scopes(map, "host_permissions");
    // Browsers take site access from one place only. Which one depends on the manifest version.
    let ignored = match manifest_version {
        Some(3) => std::mem::replace(&mut required_hosts, separate),
        Some(2) => separate,
        _ => {
            required_hosts.extend(separate);
            Vec::new()
        }
    };
    if !ignored.is_empty() {
        r.limitations.push(Limitation::new(
            "ignored_hosts",
            format!(
                "{} site pattern(s) are under a key that this manifest version does not use for site access. They grant nothing.",
                ignored.len()
            ),
        ));
    }
    optional_hosts.extend(r.scopes(map, "optional_host_permissions"));
    let hosts = Split { required: unique_scopes(required_hosts), optional: unique_scopes(optional_hosts) };

    let content_scripts = content_scripts(&mut r, map);
    let background = background(&mut r, map, manifest_version);
    let web_accessible = web_accessible(&mut r, map);
    let external = external(&mut r, map, manifest_version);
    let csp = csp(&mut r, map);

    let (claimed_id, gecko_update) = gecko(&mut r, map);
    let update_origin = r.text(map, "update_url", 2048).or(gecko_update).and_then(|u| origin_only(&u));
    let has_public_key = r.text(map, "key", 64).is_some();

    let mut unsupported_keys: Vec<String> = map.keys().filter(|k| !KNOWN_KEYS.contains(&k.as_str())).take(100).map(|k| label(k)).collect();
    unsupported_keys.sort();
    if !unsupported_keys.is_empty() {
        r.limitations.push(Limitation::new(
            "unsupported_keys",
            format!("{} key(s) are not interpreted: {}.", unsupported_keys.len(), clean(&unsupported_keys.join(", "), 300)),
        ));
    }

    let resource_references = references(&mut r, map, &content_scripts, background.as_ref());
    let declared = |statement: String, key: &str| Evidence::new(EvidenceKind::Declared, EvidenceSource::ManifestImport, statement).at(key);
    if !required.is_empty() {
        evidence.push(declared(format!("Requires {} API permission(s).", required.len()), "permissions"));
    }
    if !optional.is_empty() {
        evidence.push(declared(format!("May later ask for {} API permission(s).", optional.len()), "optional_permissions"));
    }
    if !hosts.required.is_empty() {
        evidence.push(declared(format!("Requires access to {} host pattern(s).", hosts.required.len()), "host_permissions"));
    }
    if !content_scripts.is_empty() {
        evidence.push(declared(format!("Declares {} content script group(s).", content_scripts.len()), "content_scripts"));
    }

    Ok(ManifestReport {
        manifest_version,
        name: r.text(map, "name", 256),
        version: r.text(map, "version", 64),
        description: r.text(map, "description", 500),
        claimed_id,
        has_public_key,
        permissions: Split { required, optional },
        hosts,
        content_scripts,
        background,
        web_accessible,
        external,
        csp,
        update_origin,
        resource_references,
        unsupported_keys,
        evidence,
        limitations: r.limitations.into_iter().take(200).collect(),
    })
}

fn objects<'v>(r: &mut Reader, map: &'v Map<String, Value>, key: &str) -> Vec<&'v Map<String, Value>> {
    match map.get(key) {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_SCRIPTS {
                r.limitations
                    .push(Limitation::new("list_truncated", format!("Only the first {MAX_SCRIPTS} groups of \"{key}\" were read.")));
            }
            let found: Vec<_> = items.iter().take(MAX_SCRIPTS).filter_map(Value::as_object).collect();
            if found.len() != items.len().min(MAX_SCRIPTS) {
                r.unexpected(key);
            }
            found
        }
        Some(_) => {
            r.unexpected(key);
            Vec::new()
        }
    }
}

/// The folder name of the default texts.
#[must_use]
pub fn default_locale(data: &[u8]) -> Option<String> {
    let value = parse_document(std::str::from_utf8(data).ok()?, &Limits::default()).ok()?.value;
    value.get("default_locale")?.as_str().map(|s| clean(s, 32))
}

/// Replaces `__MSG_name__` in the displayed name and description.
pub fn apply_texts(m: &mut ManifestReport, data: &[u8], limits: &Limits) {
    let Some(document) = std::str::from_utf8(data).ok().and_then(|t| parse_document(t, limits).ok()) else { return };
    let Value::Object(texts) = document.value else { return };
    let resolve = |field: &mut Option<String>, max: usize| {
        let Some(key) = field.as_deref().and_then(|t| t.strip_prefix("__MSG_")).and_then(|t| t.strip_suffix("__")) else { return };
        let found = texts.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v.get("message")).and_then(Value::as_str);
        if let Some(text) = found {
            *field = Some(clean(text, max));
        }
    };
    resolve(&mut m.name, 256);
    resolve(&mut m.description, 500);
}

fn content_scripts(r: &mut Reader, map: &Map<String, Value>) -> Vec<ContentScript> {
    objects(r, map, "content_scripts")
        .into_iter()
        .inspect(|c| {
            for key in ["include_globs", "exclude_globs"] {
                if c.contains_key(key) {
                    r.limitations.push(Limitation::new(
                        "globs_not_interpreted",
                        format!("\"{key}\" narrows a content script and was not interpreted."),
                    ));
                }
            }
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|c| ContentScript {
            matches: r.scopes(c, "matches"),
            exclude_matches: r.strings(c, "exclude_matches"),
            scripts: r.strings(c, "js"),
            styles: r.strings(c, "css"),
            all_frames: r.flag(c, "all_frames"),
            main_world: r.text(c, "world", 32).as_deref() == Some("MAIN"),
            match_origin_as_fallback: r.flag(c, "match_origin_as_fallback"),
            run_at: r.text(c, "run_at", 32),
        })
        .collect()
}

fn background(r: &mut Reader, map: &Map<String, Value>, manifest_version: Option<u64>) -> Option<Background> {
    let value = map.get("background")?;
    let Value::Object(b) = value else {
        r.unexpected("background");
        return None;
    };
    let persistent = manifest_version == Some(2) && b.get("persistent") != Some(&Value::Bool(false));
    if let Some(file) = r.text(b, "service_worker", 1024) {
        let mut files = vec![file];
        files.extend(r.strings(b, "scripts"));
        files.extend(r.text(b, "page", 1024));
        files.truncate(MAX_ITEMS);
        return Some(Background { kind: "service_worker".into(), files, persistent: false });
    }
    if let Some(page) = r.text(b, "page", 1024) {
        let mut files = vec![page];
        files.extend(r.strings(b, "scripts"));
        files.truncate(MAX_ITEMS);
        return Some(Background { kind: "page".into(), files, persistent });
    }
    let files = r.strings(b, "scripts");
    (!files.is_empty()).then(|| Background { kind: "scripts".into(), files, persistent })
}

fn web_accessible(r: &mut Reader, map: &Map<String, Value>) -> Vec<WebAccessible> {
    let Some(Value::Array(items)) = map.get("web_accessible_resources") else {
        if map.contains_key("web_accessible_resources") {
            r.unexpected("web_accessible_resources");
        }
        return Vec::new();
    };
    // Manifest V2 lists plain paths that every site can load.
    if items.iter().any(Value::is_string) {
        let resources = r.strings(map, "web_accessible_resources");
        return vec![WebAccessible { resources, matches: vec![HostScope::parse("<all_urls>")], extension_ids: Vec::new() }];
    }
    objects(r, map, "web_accessible_resources")
        .into_iter()
        .map(|w| WebAccessible {
            resources: r.strings(w, "resources"),
            matches: r.scopes(w, "matches"),
            extension_ids: r.strings(w, "extension_ids"),
        })
        .collect()
}

fn external(r: &mut Reader, map: &Map<String, Value>, _version: Option<u64>) -> Option<ExternalMessaging> {
    let value = map.get("externally_connectable")?;
    let Value::Object(e) = value else {
        r.unexpected("externally_connectable");
        return None;
    };
    let extension_ids = r.strings(e, "ids");
    Some(ExternalMessaging { matches: r.scopes(e, "matches"), any_extension: extension_ids.iter().any(|i| i == "*"), extension_ids })
}

fn csp(r: &mut Reader, map: &Map<String, Value>) -> Option<Csp> {
    let (policy, has_sandbox_policy) = match map.get("content_security_policy")? {
        Value::String(s) => (clean(s, 8192), false),
        Value::Object(o) => (r.text(o, "extension_pages", 8192).unwrap_or_default(), o.contains_key("sandbox")),
        _ => {
            r.unexpected("content_security_policy");
            return None;
        }
    };
    let given = map.get("content_security_policy").and_then(|v| v.as_str().or_else(|| v.get("extension_pages")?.as_str()));
    if given.is_some_and(|g| crate::text::units(g) > 8192) {
        r.limitations.push(Limitation::new("list_truncated", "Only the first 8192 characters of the security policy were read."));
    }
    let policy = policy.to_lowercase();
    let directives: Vec<Vec<&str>> = policy.split(';').map(|d| d.split_whitespace().collect()).collect();
    let sources = |name: &str| directives.iter().find(|d| d.first() == Some(&name)).map(|d| d.iter().skip(1).copied().collect::<Vec<_>>());
    let mut scripts = sources("script-src").or_else(|| sources("default-src")).unwrap_or_default();
    scripts.extend(["script-src-elem", "script-src-attr"].iter().filter_map(|n| sources(n)).flatten());
    if has_sandbox_policy {
        r.limitations.push(Limitation::new("sandbox_policy", "The separate policy for sandboxed pages was not interpreted."));
    }
    let mut remote: Vec<String> = scripts
        .iter()
        .filter(|s| !s.starts_with('\''))
        .map(|s| origin_only(s).unwrap_or_else(|| label(s.split('/').next().unwrap_or(""))))
        .collect();
    remote.sort();
    remote.dedup();
    if remote.len() > MAX_SOURCES {
        remote.truncate(MAX_SOURCES);
        r.limitations
            .push(Limitation::new("list_truncated", format!("Only the first {MAX_SOURCES} script sources of the policy were kept.")));
    }
    Some(Csp {
        allows_eval: scripts.contains(&"'unsafe-eval'"),
        allows_wasm: scripts.contains(&"'wasm-unsafe-eval'"),
        allows_inline: scripts.contains(&"'unsafe-inline'"),
        remote_script_origins: remote,
        has_sandbox_policy,
    })
}

const MAX_SOURCES: usize = 1000;

fn gecko(r: &mut Reader, map: &Map<String, Value>) -> (Option<String>, Option<String>) {
    let settings = ["browser_specific_settings", "applications"].iter().find_map(|k| map.get(*k)).and_then(Value::as_object);
    let Some(gecko) = settings.and_then(|s| s.get("gecko")).and_then(Value::as_object) else { return (None, None) };
    (r.text(gecko, "id", 256), r.text(gecko, "update_url", 2048))
}

fn references(r: &mut Reader, map: &Map<String, Value>, scripts: &[ContentScript], background: Option<&Background>) -> Vec<String> {
    let mut found: Vec<String> = scripts.iter().flat_map(|c| c.scripts.iter().chain(&c.styles)).cloned().collect();
    found.extend(background.iter().flat_map(|b| b.files.iter().cloned()));
    for key in ["devtools_page", "options_page"] {
        found.extend(r.text(map, key, 1024));
    }
    for (key, inner) in [
        ("options_ui", "page"),
        ("action", "default_popup"),
        ("browser_action", "default_popup"),
        ("page_action", "default_popup"),
        ("side_panel", "default_path"),
        ("sidebar_action", "default_panel"),
    ] {
        if let Some(Value::Object(o)) = map.get(key) {
            found.extend(r.text(o, inner, 1024));
        }
    }
    if let Some(Value::Object(o)) = map.get("chrome_url_overrides") {
        found.extend(o.values().filter_map(Value::as_str).map(|s| clean(s, 1024)));
    }
    found.sort();
    found.dedup();
    found.truncate(MAX_ITEMS);
    found
}
