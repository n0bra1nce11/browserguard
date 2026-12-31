//! Offline package inspection, one entry at a time so the caller can stop at any point.
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::evidence::{EngineError, Limitation};
use crate::html::{self, HtmlReport};
use crate::js::{self, Reference};
use crate::limits::Limits;
use crate::manifest::{self, ManifestReport};
use crate::text::{clean, label};
use crate::zip::{Archive, EntryIssue};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Skip {
    pub index: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SessionOptions {
    pub file_name: String,
    pub limits: Limits,
    /// Entries that stopped the engine earlier and must not be read again.
    pub skip: Vec<Skip>,
    /// Hash files and read the manifest, but do not parse scripts.
    pub skip_scripts: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    Directory,
    /// Hashed and, where the type allows it, analyzed.
    Analyzed,
    /// Hashed, but its content was not fully analyzed.
    HashedOnly,
    /// Hashed. It is not a page and no script was recognized in it.
    NoScript,
    /// Not read because of a flagged issue.
    Refused,
    /// Not read because a size limit was reached.
    OverLimit,
    /// The content did not match its description or was damaged.
    Damaged,
    Skipped,
    NotReached,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryReport {
    pub name: String,
    pub size: u32,
    pub compressed_size: u32,
    pub file_type: &'static str,
    pub sha256: Option<String>,
    pub issues: Vec<EntryIssue>,
    pub status: EntryStatus,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptReport {
    pub file: String,
    pub parsed: bool,
    pub minified: bool,
    pub references: Vec<Reference>,
    pub limitations: Vec<Limitation>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageReport {
    pub file_name: String,
    pub format: &'static str,
    pub size: usize,
    pub sha256: String,
    pub entries: Vec<EntryReport>,
    pub inflated_bytes: usize,
    pub manifest_path: Option<String>,
    pub manifest: Option<ManifestReport>,
    pub scripts: Vec<ScriptReport>,
    pub html: Vec<HtmlReport>,
    pub missing_references: Vec<String>,
    /// True only when every file was read and analyzed.
    pub complete: bool,
    pub limitations: Vec<Limitation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub done: bool,
    pub processed: usize,
    pub total: usize,
    /// Archive index of the entry that the next step will read.
    pub next: Option<usize>,
}

impl PackageReport {
    /// Wraps a manifest that was imported on its own.
    pub fn from_manifest(file_name: &str, text: &str, limits: &Limits) -> Result<Self, EngineError> {
        let manifest = manifest::analyze(text, limits)?;
        Ok(Self {
            file_name: label(file_name),
            format: "manifest",
            size: text.len(),
            sha256: hex(text.as_bytes()),
            entries: Vec::new(),
            inflated_bytes: 0,
            manifest_path: None,
            manifest: Some(manifest),
            scripts: Vec::new(),
            html: Vec::new(),
            missing_references: Vec::new(),
            complete: false,
            limitations: vec![Limitation::new("manifest_only", "Only the manifest was read. The extension's code was not available.")],
        })
    }
}

enum ManifestChoice {
    Found(usize, String),
    Missing,
    Ambiguous,
}

pub struct PackageSession {
    archive: Archive<'static>,
    options: SessionOptions,
    queue: Vec<usize>,
    position: usize,
    base: String,
    manifest_index: Option<usize>,
    references_left: usize,
    /// Different remote script hosts that may still be listed.
    origins_left: usize,
    /// Files that a page or the manifest loads as scripts, in lower case.
    /// Files that something loads as a script, with the page that names them.
    script_names: HashMap<String, Option<usize>>,
    /// Files that were read as a whole script, not only as a page.
    whole_scripts: HashSet<String>,
    /// The file with the default texts, in lower case, while the name still needs it.
    texts: Option<String>,
    report: PackageReport,
}

const MAX_REMOTE_HOSTS: usize = 1000;

fn hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Splits a CRX3 header from the ZIP data behind it.
fn payload(mut bytes: Vec<u8>) -> Result<(&'static str, Vec<u8>), EngineError> {
    if !bytes.starts_with(b"Cr24") {
        return Ok(("zip", bytes));
    }
    let word = |at: usize| bytes.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes);
    if word(4) != Some(3) {
        return Err(EngineError::new("crx_version_unsupported", "Only version 3 CRX packages are supported."));
    }
    let start = word(8).and_then(|n| (n as usize).checked_add(12)).filter(|n| *n <= bytes.len());
    let start = start.ok_or_else(|| EngineError::new("archive_damaged", "The CRX header is damaged or incomplete."))?;
    Ok(("crx3", bytes.split_off(start)))
}

fn by_extension(name: &str) -> &'static str {
    let file = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    match file.rsplit_once('.').map_or("", |(_, e)| e) {
        "js" | "mjs" | "cjs" => "javascript",
        "json" | "map" => "json",
        "html" | "htm" | "shtml" | "shtm" | "ehtml" | "xhtml" | "xht" | "xhtm" => "html",
        "css" => "stylesheet",
        "wasm" => "webassembly",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "ico" | "avif" | "bmp" => "image",
        "svg" => "svg",
        "woff" | "woff2" | "ttf" | "otf" => "font",
        "zip" | "crx" | "xpi" | "jar" | "gz" | "7z" | "rar" | "tar" | "br" => "archive",
        "exe" | "dll" | "so" | "dylib" | "msi" | "sh" | "bat" | "cmd" | "ps1" | "apk" => "program",
        "txt" | "md" | "license" => "text",
        _ => "other",
    }
}

/// Content wins over the file name for types that matter.
fn classify(name: &str, data: &[u8]) -> &'static str {
    const MAGIC: [(&[u8], &str); 8] = [
        (b"\0asm", "webassembly"),
        (b"PK\x03\x04", "archive"),
        (b"Cr24", "archive"),
        (b"\x1f\x8b", "archive"),
        (b"Rar!", "archive"),
        (b"\x7fELF", "program"),
        (b"MZ", "program"),
        (b"\xcf\xfa\xed\xfe", "program"),
    ];
    let named = by_extension(name);
    if matches!(named, "javascript" | "html" | "json" | "text" | "stylesheet")
        && !data.starts_with(b"\0asm")
        && !data.starts_with(b"PK\x03\x04")
    {
        return named;
    }
    MAGIC.iter().find(|(m, _)| data.starts_with(m)).map_or(named, |(_, t)| t)
}

/// How a file can act as a page. The browser decides by name, and by content if the name says nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PageKind {
    Page,
    /// SVG and other XML. Reported only if it holds scripts.
    Xml,
    /// Could be shown as a page or as text.
    Unsure,
}

fn page_kind(name: &str, data: &[u8]) -> Option<PageKind> {
    let wide = decode_wide(data);
    let data = wide.as_deref().map_or(data, str::as_bytes);
    let file = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    let extension = file.rsplit_once('.').map_or("", |(_, e)| e);
    let named = by_extension(name);
    if named == "html" {
        return Some(PageKind::Page);
    }
    if named == "svg" || matches!(extension, "xml" | "xsl" | "xslt" | "xbl" | "rdf") {
        return Some(PageKind::Xml);
    }
    if matches!(named, "javascript" | "stylesheet" | "image" | "font" | "webassembly") || matches!(extension, "json" | "txt") {
        return None;
    }
    let text = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data).trim_ascii_start();
    (text.starts_with(b"<") && html::mentions_script(data)).then_some(if named == "other" { PageKind::Page } else { PageKind::Unsure })
}

/// Text of a file that begins with a UTF-16 mark.
fn decode_wide(data: &[u8]) -> Option<String> {
    let read = |f: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = data.as_chunks::<2>().0.iter().skip(1).copied().map(f).collect();
        String::from_utf16_lossy(&units)
    };
    match data {
        [0xff, 0xfe, ..] => Some(read(u16::from_le_bytes)),
        [0xfe, 0xff, ..] => Some(read(u16::from_be_bytes)),
        _ => None,
    }
}

/// Text of a script, and whether another character set could change its meaning.
fn script_text(data: &[u8]) -> (String, bool) {
    if let Some(text) = decode_wide(data) {
        return (text, true);
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    (String::from_utf8_lossy(data).into_owned(), std::str::from_utf8(data).is_ok())
}

/// What a file holds that nothing is known to load as a script.
enum Content {
    /// It cannot be a script, or a script without anything to report.
    Plain,
    Code(js::JsReport),
    Unsure,
}

/// Names that a script needs to do anything worth reporting.
fn mentions_code(data: &[u8]) -> bool {
    const NAMES: [&str; 8] =
        ["eval(", "Function(", "fetch(", "importScripts", "XMLHttpRequest", "WebSocket", "sendBeacon", "document.cookie"];
    let text: String = String::from_utf8_lossy(data).chars().filter(|c| *c != '\0').collect();
    // `chrome.google.com` is an address. `chrome.cookies` is a browser function.
    let calls = |root: &str| {
        text.match_indices(root).any(|(i, _)| {
            let rest = text.get(i + root.len()..).unwrap_or_default().trim_start();
            let rest = rest.strip_prefix('?').unwrap_or(rest);
            let member = rest.strip_prefix('.').map(str::trim_start);
            let name = member.map(|m| m.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default());
            rest.starts_with('[') || member.is_some_and(|m| m.starts_with('[')) || name.is_some_and(js::known_namespace)
        })
    };
    NAMES.iter().any(|n| text.contains(n)) || calls("chrome") || calls("browser")
}

/// Text without a UTF-16 mark that is still mostly ASCII when read as UTF-16.
fn unmarked_wide(data: &[u8]) -> Vec<String> {
    let units = data.as_chunks::<2>().0;
    [u16::from_le_bytes, u16::from_be_bytes]
        .into_iter()
        .filter_map(|read: fn([u8; 2]) -> u16| {
            let ascii = units.iter().filter(|u| (9..127).contains(&read(**u))).count();
            (ascii * 2 > units.len()).then(|| String::from_utf16_lossy(&units.iter().copied().map(read).collect::<Vec<_>>()))
        })
        .collect()
}

/// Browsers run almost any file as a script if something names it, and that can be hidden from
/// this engine. So code is recognized by content.
fn content(name: &str, data: &[u8], page: bool, options: &SessionOptions, limits: &Limits) -> Content {
    // Browsers refuse to run files that are served with these types.
    const MEDIA: [&str; 23] = [
        "png", "apng", "jpg", "jpeg", "gif", "webp", "ico", "avif", "bmp", "svg", "csv", "mp3", "ogg", "oga", "wav", "flac", "m4a", "opus",
        "mp4", "m4v", "webm", "ogv", "mpeg",
    ];
    let extension = name.rsplit('/').next().and_then(|f| f.rsplit_once('.')).map_or(String::new(), |(_, e)| e.to_ascii_lowercase());
    let json = serde_json::from_slice::<serde::de::IgnoredAny>(data).is_ok();
    // A JSON object is never a valid script. A JSON text or list can be one.
    if MEDIA.contains(&extension.as_str()) || (json && data.trim_ascii_start().starts_with(b"{")) {
        return Content::Plain;
    }
    if options.skip_scripts {
        return Content::Unsure;
    }
    let marked = decode_wide(data).is_some();
    let mut candidates = if marked { Vec::new() } else { unmarked_wide(data) };
    if candidates.is_empty() && !marked && is_binary(data) {
        return Content::Plain;
    }
    let mentions = !page && mentions_code(data);
    let otherwise = if mentions { Content::Unsure } else { Content::Plain };
    if json || data.len() > limits.max_source_bytes {
        return otherwise;
    }
    let (text, sure) = script_text(data);
    if text.contains("<!--") || text.contains("-->") {
        candidates.push(text.replace("<!--", "//").replace("-->", "//"));
    }
    candidates.push(text);
    for candidate in candidates {
        let report = js::analyze(&candidate, limits);
        let has = |c: &str| report.limitations.iter().any(|l| l.code == c);
        if !report.parsed || has("syntax_errors") {
            continue;
        }
        if !report.references.is_empty() || has("reference_limit") || has("visit_depth_limit") {
            return Content::Code(report);
        }
        if !sure {
            return Content::Unsure;
        }
    }
    otherwise
}

/// True if a control character comes before anything that could enclose it in a script.
fn is_binary(data: &[u8]) -> bool {
    for (i, c) in data.iter().enumerate() {
        match c {
            b'/' | b'"' | b'\'' | b'`' => return false,
            b'<' | b'-' | b'#' if data.get(i + 1).is_some_and(|n| matches!(n, b'!' | b'-')) => return false,
            0..=8 | 14..=26 | 28..=31 | 127 => return true,
            _ => {}
        }
    }
    false
}

fn choose_manifest(archive: &Archive) -> ManifestChoice {
    let matching = |path: &dyn Fn(&str) -> bool| -> Vec<usize> {
        archive.entries().iter().enumerate().filter(|(_, e)| !e.directory && path(&e.name)).map(|(i, _)| i).collect()
    };
    let mut found = matching(&|n| n.eq_ignore_ascii_case("manifest.json"));
    if found.is_empty() {
        found = matching(&|n| n.split_once('/').is_some_and(|(_, f)| f.eq_ignore_ascii_case("manifest.json")));
    }
    match found.as_slice() {
        [] => ManifestChoice::Missing,
        [one] => {
            let name = archive.entries().get(*one).map(|e| e.name.clone()).unwrap_or_default();
            ManifestChoice::Found(*one, name)
        }
        _ => ManifestChoice::Ambiguous,
    }
}

impl PackageSession {
    pub fn open(bytes: Vec<u8>, options: SessionOptions) -> Result<Self, EngineError> {
        let options = SessionOptions { limits: options.limits.clamped(), ..options };
        let limits = options.limits;
        if bytes.len() > limits.max_input_bytes {
            return Err(EngineError::new("input_too_large", format!("The file is larger than the {} byte limit.", limits.max_input_bytes)));
        }
        let (size, sha256) = (bytes.len(), hex(&bytes));
        let (format, bytes) = payload(bytes)?;
        let archive = Archive::open(bytes, &limits)?;

        let mut limitations = vec![Limitation::new(
            "static_only",
            "The code was read, not run. Values passed between variables, and code loaded or built at run time, are not followed.",
        )];
        if format == "crx3" {
            limitations.push(Limitation::new(
                "signature_not_verified",
                "The package signature was not checked, so the publisher is not confirmed.",
            ));
        }
        let (manifest_index, manifest_path) = match choose_manifest(&archive) {
            ManifestChoice::Found(i, name) => (Some(i), Some(name)),
            ManifestChoice::Missing => {
                limitations.push(Limitation::new("manifest_missing", "The package has no manifest.json at its top level."));
                (None, None)
            }
            ManifestChoice::Ambiguous => {
                limitations.push(Limitation::new(
                    "manifest_ambiguous",
                    "The package has more than one manifest.json. None was chosen, because programs may disagree on which one counts.",
                ));
                (None, None)
            }
        };
        let base = manifest_path.as_deref().and_then(|p| p.rsplit_once('/')).map_or(String::new(), |(b, _)| format!("{b}/"));

        let skip: HashMap<usize, &str> = options.skip.iter().map(|s| (s.index, s.reason.as_str())).collect();
        let mut queue = Vec::new();
        let entries: Vec<EntryReport> = archive
            .entries()
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let status = if e.directory {
                    EntryStatus::Directory
                } else if !e.readable() {
                    EntryStatus::Refused
                } else if skip.contains_key(&i) {
                    EntryStatus::Skipped
                } else {
                    queue.push(i);
                    EntryStatus::NotReached
                };
                EntryReport {
                    name: e.name.clone(),
                    size: e.size,
                    compressed_size: e.compressed_size,
                    file_type: by_extension(&e.name),
                    sha256: None,
                    issues: e.issues.clone(),
                    status,
                }
            })
            .collect();
        // The manifest first, then scripts and pages, so an early stop keeps what matters most.
        queue.sort_by_key(|i| {
            let kind = entries.get(*i).map_or("", |e| e.file_type);
            (Some(*i) != manifest_index, !matches!(kind, "javascript" | "html"), *i)
        });
        let mut reasons: Vec<&str> = skip.values().copied().collect();
        reasons.sort_unstable();
        reasons.dedup();
        for reason in reasons {
            let count = skip.values().filter(|r| **r == reason).count();
            limitations
                .push(Limitation::new(&clean(reason, 40), format!("{count} file(s) stopped the analysis engine and were left out.")));
        }
        let report = PackageReport {
            file_name: label(&options.file_name),
            format,
            size,
            sha256,
            entries,
            inflated_bytes: 0,
            manifest_path,
            manifest: None,
            scripts: Vec::new(),
            html: Vec::new(),
            missing_references: Vec::new(),
            complete: false,
            limitations,
        };
        Ok(Self {
            origins_left: MAX_REMOTE_HOSTS,
            script_names: HashMap::new(),
            whole_scripts: HashSet::new(),
            texts: None,
            archive,
            references_left: limits.max_references,
            options,
            queue,
            position: 0,
            base,
            manifest_index,
            report,
        })
    }

    #[must_use]
    pub fn progress(&self) -> Progress {
        let next = self.queue.get(self.position).copied();
        Progress { done: next.is_none(), processed: self.position, total: self.queue.len(), next }
    }

    /// Reads one entry.
    pub fn step(&mut self) -> Progress {
        if let Some(index) = self.queue.get(self.position).copied() {
            self.position += 1;
            self.process(index);
        }
        self.progress()
    }

    fn process(&mut self, index: usize) {
        let limits = self.options.limits;
        let left = limits.max_total_inflated_bytes.saturating_sub(self.report.inflated_bytes);
        let result = self.archive.read(index, left);
        let is_manifest = self.manifest_index == Some(index);
        let Some(entry) = self.report.entries.get_mut(index) else { return };
        let data = match result {
            Ok(data) => data,
            Err(e) => {
                entry.status = if e.code == "entry_too_large" { EntryStatus::OverLimit } else { EntryStatus::Damaged };
                if is_manifest {
                    self.report.limitations.push(Limitation::new("manifest_unreadable", e.message));
                }
                return;
            }
        };
        self.report.inflated_bytes += data.len();
        entry.sha256 = Some(hex(&data));
        entry.file_type = classify(&entry.name, &data);
        entry.status = EntryStatus::Analyzed;
        let name = entry.name.clone();
        if is_manifest {
            match std::str::from_utf8(&data)
                .map_err(|_| "The manifest is not UTF-8 text.".to_owned())
                .and_then(|t| manifest::analyze(t, &limits).map_err(|e| e.message))
            {
                Ok(m) => {
                    let files = m
                        .content_scripts
                        .iter()
                        .flat_map(|c| &c.scripts)
                        .chain(m.background.iter().flat_map(|b| &b.files))
                        .filter(|f| by_extension(f) != "html");
                    self.script_names.extend(files.map(|f| (html::resolve(&self.base, &name, f), None)));
                    if m.name.iter().chain(&m.description).any(|t| t.starts_with("__MSG_")) {
                        let locale = manifest::default_locale(&data).unwrap_or_default();
                        self.texts = Some(format!("{}_locales/{locale}/messages.json", self.base).to_lowercase());
                    }
                    self.report.manifest = Some(m);
                }
                Err(message) => {
                    entry.status = EntryStatus::HashedOnly;
                    self.report.limitations.push(Limitation::new("manifest_unreadable", message));
                }
            }
            return;
        }
        let path = name.to_lowercase();
        if self.texts.as_ref() == Some(&path)
            && let Some(m) = &mut self.report.manifest
        {
            manifest::apply_texts(m, &data, &limits);
            self.texts = None;
        }
        let page = page_kind(&name, &data);
        if self.script_names.contains_key(&path) && page.is_none() && entry.file_type != "webassembly" {
            entry.file_type = "javascript";
        }
        let found = if entry.file_type == "javascript" {
            Content::Plain
        } else {
            let mut file_limits = limits;
            file_limits.max_references_per_file = limits.max_references_per_file.min(self.references_left);
            content(&name, &data, page.is_some(), &self.options, &file_limits)
        };
        match found {
            Content::Code(report) if page.is_none() => {
                entry.file_type = "javascript";
                self.script(index, name, report, true);
                return;
            }
            // A file that is a page and also a script is not described well by one of them.
            Content::Code(_) | Content::Unsure => entry.status = EntryStatus::HashedOnly,
            Content::Plain if page.is_none() && entry.file_type != "javascript" => entry.status = EntryStatus::NoScript,
            Content::Plain => {}
        }
        if let Some(kind) = page {
            if data.len() > limits.max_source_bytes {
                entry.status = EntryStatus::HashedOnly;
            } else {
                self.page(index, name, &data, kind);
            }
            return;
        }
        match entry.file_type {
            "javascript" if self.options.skip_scripts || data.len() > limits.max_source_bytes => entry.status = EntryStatus::HashedOnly,
            "javascript" => {
                let mut file_limits = limits;
                file_limits.max_references_per_file = limits.max_references_per_file.min(self.references_left);
                let (text, sure) = script_text(&data);
                let r = js::analyze(&text, &file_limits);
                self.script(index, name, r, sure);
            }
            _ => {}
        }
    }

    fn script(&mut self, index: usize, name: String, r: js::JsReport, sure: bool) {
        if (!r.parsed || !r.limitations.is_empty() || !sure)
            && let Some(entry) = self.report.entries.get_mut(index)
        {
            entry.status = EntryStatus::HashedOnly;
        }
        self.references_left = self.references_left.saturating_sub(r.references.len());
        self.whole_scripts.insert(name.clone());
        self.report.scripts.push(ScriptReport {
            file: name,
            parsed: r.parsed,
            minified: r.minified,
            references: r.references,
            limitations: r.limitations,
        });
    }

    /// Reads a page, its script addresses and the code inside it.
    fn page(&mut self, index: usize, name: String, data: &[u8], kind: PageKind) {
        let mut page = html::scan(&name, data);
        if kind != PageKind::Page && !page.cut && page.report.remote_scripts.is_empty() && page.local.is_empty() && page.inline.is_empty() {
            return;
        }
        for l in &page.local {
            self.script_names.entry(html::resolve(&self.base, &name, l)).or_insert(Some(index));
        }
        if kind == PageKind::Unsure {
            if let Some(entry) = self.report.entries.get_mut(index) {
                entry.status = EntryStatus::HashedOnly;
            }
            return;
        }
        let hosts = &mut page.report.remote_scripts;
        let mut partial = page.cut || hosts.len() > self.origins_left;
        hosts.truncate(self.origins_left);
        self.origins_left -= hosts.len();
        self.report.html.push(page.report);
        if !page.inline.is_empty() {
            if self.options.skip_scripts {
                partial = true;
            } else {
                let script = self.inline(name, &page.inline);
                partial |= !script.parsed || !script.limitations.is_empty();
                self.report.scripts.push(script);
            }
        }
        if partial && let Some(entry) = self.report.entries.get_mut(index) {
            entry.status = EntryStatus::HashedOnly;
        }
    }

    fn inline(&mut self, file: String, pieces: &[html::Inline]) -> ScriptReport {
        let mut out = ScriptReport { file, parsed: true, minified: false, references: Vec::new(), limitations: Vec::new() };
        for piece in pieces {
            let mut limits = self.options.limits;
            limits.max_references_per_file = limits.max_references_per_file.min(self.references_left).saturating_sub(out.references.len());
            let r = js::analyze(&piece.code, &limits);
            out.parsed &= r.parsed;
            out.minified |= r.minified;
            for l in r.limitations {
                if !out.limitations.contains(&l) && out.limitations.len() < 10 {
                    out.limitations.push(l);
                }
            }
            for mut n in r.references {
                n.line = n.line.saturating_add(piece.line.saturating_sub(1));
                match out.references.iter_mut().find(|k| (k.category, &k.name, &k.origin) == (n.category, &n.name, &n.origin)) {
                    Some(k) => k.count = k.count.saturating_add(n.count),
                    None => out.references.push(n),
                }
            }
        }
        self.references_left = self.references_left.saturating_sub(out.references.len());
        out
    }

    /// Closes the session and states everything that was not covered.
    #[must_use]
    pub fn finish(mut self) -> PackageReport {
        let r = &mut self.report;
        if self.texts.is_some() {
            r.limitations
                .push(Limitation::new("name_not_resolved", "The name is a reference to a text file that was not found or not read."));
        }
        // A page can load any file as a script, even another page.
        for e in &mut r.entries {
            let named = self.script_names.remove(&e.name.to_lowercase()).is_some();
            if named && matches!(e.status, EntryStatus::Analyzed | EntryStatus::NoScript) && !self.whole_scripts.contains(&e.name) {
                e.status = EntryStatus::HashedOnly;
            }
        }
        // A page that loads a script nobody found may have been understood wrongly.
        for page in self.script_names.values().flatten() {
            if let Some(e) = r.entries.get_mut(*page).filter(|e| e.status == EntryStatus::Analyzed) {
                e.status = EntryStatus::HashedOnly;
            }
        }
        let count = |s: EntryStatus| r.entries.iter().filter(|e| e.status == s).count();
        let notes = [
            (
                count(EntryStatus::Refused),
                "entries_refused",
                "file(s) were listed but not read because their archive records are unsafe or unsupported.",
            ),
            (count(EntryStatus::OverLimit), "inflate_limit", "file(s) were not read because the decompression limit was reached."),
            (count(EntryStatus::Damaged), "entries_damaged", "file(s) are damaged or do not match their archive records."),
            (count(EntryStatus::HashedOnly), "partly_analyzed", "file(s) were hashed but not fully analyzed."),
            (count(EntryStatus::NotReached), "analysis_incomplete", "file(s) were not reached before the analysis stopped."),
            (
                r.entries.iter().filter(|e| e.file_type == "archive").count(),
                "nested_archive",
                "archive(s) inside the package were not opened.",
            ),
        ];
        let others = count(EntryStatus::NoScript);
        for (n, code, text) in notes {
            if n > 0 {
                r.limitations.push(Limitation::new(code, format!("{n} {text}")));
            }
        }
        if others > 0 {
            let text = "file(s) were not recognized as pages or scripts. Only their hashes were recorded.";
            r.limitations.push(Limitation::new("not_scripts", format!("{others} {text}")));
        }
        if let Some(m) = &r.manifest {
            let names: HashSet<&str> = r.entries.iter().map(|e| e.name.as_str()).collect();
            r.missing_references = m
                .resource_references
                .iter()
                .filter(|p| {
                    let path = p.split(['?', '#']).next().unwrap_or("").trim_start_matches("./").trim_start_matches('/');
                    !path.contains("//")
                        && !path.is_empty()
                        && !path.contains('*')
                        && !names.contains(format!("{}{path}", self.base).as_str())
                })
                .cloned()
                .collect();
        }
        let covered = |s: EntryStatus| matches!(s, EntryStatus::Directory | EntryStatus::Analyzed | EntryStatus::NoScript);
        r.complete = r.manifest.as_ref().is_some_and(|m| !m.limitations.iter().any(crate::rules::partial))
            && r.entries.iter().all(|e| covered(e.status) && e.file_type != "archive");
        r.scripts.sort_by(|a, b| a.file.cmp(&b.file));
        r.html.sort_by(|a, b| a.file.cmp(&b.file));
        self.report
    }
}
