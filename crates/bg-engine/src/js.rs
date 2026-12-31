//! Static JavaScript reading based on a real syntax tree. The source is parsed and never run.
//!
//! References are found by syntax. Data flow is not followed: a value copied into another
//! variable is not traced, and unreachable code is reported like any other.
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentTarget, BindingIdentifier, BindingPattern, CallExpression, ComputedMemberExpression,
    ExportAllDeclaration, ExportFromDeclaration, Expression, ImportDeclaration, ImportExpression, NewExpression, PropertyKey, Statement,
    StaticMemberExpression, StringLiteral, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use serde::{Deserialize, Serialize};

use crate::evidence::Limitation;
use crate::limits::Limits;
use crate::nesting;
use crate::permissions::CATALOGUE;
use crate::text::{label, origin_only};

const MAX_VISIT_DEPTH: usize = 700;
const HEX_NAMES_THRESHOLD: usize = 20;
const ENCODED_STRING_BYTES: usize = 1000;
const STRING_TABLE_SIZE: usize = 200;
const ESCAPES_THRESHOLD: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    BrowserApi,
    DynamicExecution,
    RemoteCode,
    Network,
    UrlLiteral,
    Obfuscation,
}

/// One kind of reference in one file, with its first location and how often it occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reference {
    pub category: Category,
    pub name: String,
    /// Scheme and host only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub line: u32,
    pub column: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JsReport {
    pub parsed: bool,
    pub minified: bool,
    pub references: Vec<Reference>,
    pub limitations: Vec<Limitation>,
}

/// API namespaces without a permission of their own.
const EXTRA_NAMESPACES: [&str; 14] = [
    "runtime",
    "extension",
    "i18n",
    "action",
    "browserAction",
    "pageAction",
    "windows",
    "commands",
    "omnibox",
    "permissions",
    "dom",
    "types",
    "contentScripts",
    "sidebarAction",
];
const GLOBALS: [&str; 4] = ["window", "self", "globalThis", "top"];

fn known_namespace(name: &str) -> bool {
    EXTRA_NAMESPACES.contains(&name) || CATALOGUE.iter().any(|p| p.name.split('.').next() == Some(name))
}

/// Analyzes one source file within the limits.
#[must_use]
pub fn analyze(source: &str, limits: &Limits) -> JsReport {
    let longest = source.lines().map(str::len).max().unwrap_or(0);
    let minified = longest > 1000 && source.len() / source.lines().count().max(1) > 300;
    let mut report = JsReport { parsed: false, minified, references: Vec::new(), limitations: Vec::new() };
    if !nesting::within(source, limits.max_js_depth) {
        report.limitations.push(Limitation::new("nesting_limit", "The code is nested too deeply to parse safely."));
        return report;
    }
    let allocator = Allocator::default();
    let mut parsed = Parser::new(&allocator, source, SourceType::mjs()).parse();
    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        // Classic scripts allow syntax that modules reject.
        let script = Parser::new(&allocator, source, SourceType::cjs()).parse();
        if !script.fatal_error && (parsed.fatal_error || script.diagnostics.len() < parsed.diagnostics.len()) {
            parsed = script;
        }
    }
    if parsed.fatal_error {
        report.limitations.push(Limitation::new("syntax_not_supported", "The file could not be parsed as JavaScript."));
        return report;
    }
    if !parsed.diagnostics.is_empty() {
        report.limitations.push(Limitation::new("syntax_errors", "The file has syntax errors, so some references may be missing."));
    }
    let mut finder = Finder {
        found: Vec::new(),
        depth: 0,
        cut: false,
        limit: limits.max_references_per_file,
        dropped: false,
        hex_names: 0,
        encoded: None,
        table: None,
    };
    finder.visit_program(&parsed.program);
    finder.finish_obfuscation(source);
    if finder.cut {
        report.limitations.push(Limitation::new("visit_depth_limit", "Parts of a very long expression were not inspected."));
    }
    if finder.dropped {
        report.limitations.push(Limitation::new(
            "reference_limit",
            format!("Only the first {} different references were kept.", limits.max_references_per_file),
        ));
    }
    report.references = locate(source, finder.found);
    report.parsed = true;
    report
}

struct Found {
    category: Category,
    name: String,
    origin: Option<String>,
    at: u32,
    count: u32,
}

struct Finder {
    found: Vec<Found>,
    depth: usize,
    cut: bool,
    limit: usize,
    dropped: bool,
    hex_names: usize,
    encoded: Option<u32>,
    table: Option<u32>,
}

/// Converts byte offsets to one-based lines and columns in a single pass.
fn locate(source: &str, mut found: Vec<Found>) -> Vec<Reference> {
    found.sort_by_key(|f| f.at);
    let (mut line, mut column, mut position) = (1u32, 1u32, 0usize);
    let mut chars = source.char_indices().peekable();
    let mut out: Vec<Reference> = found
        .into_iter()
        .map(|f| {
            while position < f.at as usize {
                let Some((i, c)) = chars.next() else { break };
                position = i + c.len_utf8();
                if c == '\n' {
                    line += 1;
                    column = 1;
                } else {
                    column += 1;
                }
            }
            Reference { category: f.category, name: f.name, origin: f.origin, line, column, count: f.count }
        })
        .collect();
    out.sort_by(|a, b| a.category.cmp(&b.category).then_with(|| a.name.cmp(&b.name)).then_with(|| a.origin.cmp(&b.origin)));
    out
}

/// The literal text at the start of an expression, if there is any.
fn literal_prefix(e: &Expression) -> Option<String> {
    match e.get_inner_expression() {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_owned),
        Expression::TemplateLiteral(t) => t.quasis.first().map(|q| q.value.raw.as_str().to_owned()),
        Expression::BinaryExpression(b) => {
            let mut left = &b.left;
            for _ in 0..64 {
                match left.get_inner_expression() {
                    Expression::BinaryExpression(inner) => left = &inner.left,
                    Expression::StringLiteral(s) => return s.value.as_str().map(str::to_owned),
                    _ => return None,
                }
            }
            None
        }
        _ => None,
    }
}

fn is_remote(url: &str) -> bool {
    let u = url.trim_start().to_ascii_lowercase();
    ["http://", "https://", "//"].iter().any(|p| u.starts_with(p))
}
fn origin_of(url: &str) -> Option<String> {
    let u = url.trim();
    // A scheme-relative address keeps its leading slashes.
    origin_only(u)
}

/// Splits `a.b["c"]` into names, outermost root first. Stops at anything computed.
fn chain<'e>(e: &'e Expression, out: &mut Vec<&'e str>) -> bool {
    let mut current = e.get_inner_expression();
    let start = out.len();
    for _ in 0..12 {
        match current {
            Expression::Identifier(i) => {
                out.push(i.name.as_str());
                if let Some(added) = out.get_mut(start..) {
                    added.reverse();
                }
                return true;
            }
            Expression::StaticMemberExpression(m) => {
                out.push(m.property.name.as_str());
                current = m.object.get_inner_expression();
            }
            Expression::ComputedMemberExpression(m) => {
                let Expression::StringLiteral(s) = m.expression.get_inner_expression() else { return false };
                let Some(s) = s.value.as_str() else { return false };
                out.push(s);
                current = m.object.get_inner_expression();
            }
            Expression::ChainExpression(c) => match c.expression.as_member_expression() {
                Some(oxc_ast::ast::MemberExpression::StaticMemberExpression(m)) => {
                    out.push(m.property.name.as_str());
                    current = m.object.get_inner_expression();
                }
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

/// Drops `window.` and similar prefixes.
fn path_of<'e>(e: &'e Expression) -> Option<Vec<&'e str>> {
    let mut names = Vec::new();
    if !chain(e, &mut names) {
        return None;
    }
    while names.len() > 1 && names.first().is_some_and(|n| GLOBALS.contains(n)) {
        names.remove(0);
    }
    Some(names)
}

fn browser_api(names: &[&str]) -> Option<String> {
    let (root, rest) = names.split_first()?;
    let namespace = *rest.first()?;
    if !matches!(*root, "chrome" | "browser") || !known_namespace(namespace) {
        return None;
    }
    Some(label(&rest.iter().take(2).copied().collect::<Vec<_>>().join(".")))
}

fn argument<'e, 'a>(arguments: &'e [Argument<'a>], index: usize) -> Option<&'e Expression<'a>> {
    arguments.get(index).and_then(Argument::as_expression)
}

impl Finder {
    fn add(&mut self, category: Category, name: impl Into<String>, origin: Option<String>, span: Span) {
        let name = name.into();
        if let Some(f) = self.found.iter_mut().find(|f| f.category == category && f.name == name && f.origin == origin) {
            f.count = f.count.saturating_add(1);
            f.at = f.at.min(span.start);
        } else if self.found.len() < self.limit {
            self.found.push(Found { category, name, origin, at: span.start, count: 1 });
        } else {
            self.dropped = true;
        }
    }

    fn remote_import(&mut self, url: &str, span: Span) {
        if is_remote(url) {
            self.add(Category::RemoteCode, "import from a remote address", origin_of(url), span);
        }
    }

    fn callee(&mut self, callee: &Expression, arguments: &[Argument], span: Span, is_new: bool) {
        let first = argument(arguments, 0);
        let first_text = first.and_then(literal_prefix);
        let origin = first_text.as_deref().filter(|u| u.contains("//")).and_then(origin_of);
        if let Some(names) = path_of(callee) {
            match names.as_slice() {
                ["eval"] if !is_new => self.add(Category::DynamicExecution, "eval", None, span),
                ["Function"] => self.add(Category::DynamicExecution, "Function constructor", None, span),
                ["setTimeout" | "setInterval"] if first_text.is_some() => self.add(Category::DynamicExecution, "string timer", None, span),
                ["WebAssembly", method @ ("instantiate" | "compile" | "instantiateStreaming" | "compileStreaming" | "Module")] => {
                    self.add(Category::DynamicExecution, format!("WebAssembly.{method}"), None, span);
                }
                ["importScripts"] => {
                    for a in arguments.iter().filter_map(Argument::as_expression) {
                        if let Some(url) = literal_prefix(a).filter(|u| is_remote(u)) {
                            self.add(Category::RemoteCode, "importScripts from a remote address", origin_of(&url), span);
                        }
                    }
                }
                ["Worker" | "SharedWorker"] if first_text.as_deref().is_some_and(is_remote) => {
                    self.add(Category::RemoteCode, "worker from a remote address", origin, span);
                }
                ["fetch"] => self.add(Category::Network, "fetch", origin, span),
                [name @ ("XMLHttpRequest" | "WebSocket" | "EventSource" | "RTCPeerConnection" | "WebTransport")] if is_new => {
                    self.add(Category::Network, *name, origin, span);
                }
                ["navigator", "sendBeacon"] => self.add(Category::Network, "sendBeacon", origin, span),
                _ => {}
            }
        }
        if let Expression::StaticMemberExpression(m) = callee.get_inner_expression()
            && m.property.name == "constructor"
            && first_text.is_some()
        {
            self.add(Category::DynamicExecution, "constructor call with a string", None, span);
        }
    }

    fn finish_obfuscation(&mut self, source: &str) {
        let start = Span::new(0, 0);
        if self.hex_names >= HEX_NAMES_THRESHOLD {
            self.add(Category::Obfuscation, "machine-generated names", None, start);
        }
        if let Some(at) = self.encoded {
            self.add(Category::Obfuscation, "long encoded text", None, Span::new(at, at));
        }
        if let Some(at) = self.table {
            self.add(Category::Obfuscation, "large text table", None, Span::new(at, at));
        }
        if source.matches("\\x").take(ESCAPES_THRESHOLD).count() == ESCAPES_THRESHOLD {
            self.add(Category::Obfuscation, "many escaped characters", None, start);
        }
    }
}

impl<'a> Visit<'a> for Finder {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if self.depth >= MAX_VISIT_DEPTH {
            self.cut = true;
            return;
        }
        self.depth += 1;
        // Long `a + b + c` chains lean left. A loop keeps them from using the stack.
        let mut current = it;
        loop {
            match current {
                Expression::BinaryExpression(b) => {
                    self.visit_expression(&b.right);
                    current = &b.left;
                }
                Expression::LogicalExpression(b) => {
                    self.visit_expression(&b.right);
                    current = &b.left;
                }
                _ => {
                    walk::walk_expression(self, current);
                    break;
                }
            }
        }
        self.depth -= 1;
    }

    fn visit_statement(&mut self, it: &Statement<'a>) {
        if self.depth >= MAX_VISIT_DEPTH {
            self.cut = true;
            return;
        }
        self.depth += 1;
        walk::walk_statement(self, it);
        self.depth -= 1;
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        let mut names = Vec::new();
        if chain(&it.object, &mut names) {
            names.push(it.property.name.as_str());
            while names.len() > 1 && names.first().is_some_and(|n| GLOBALS.contains(n)) {
                names.remove(0);
            }
            if let Some(api) = browser_api(&names) {
                self.add(Category::BrowserApi, api, None, it.span);
                return;
            }
        }
        if self.depth >= MAX_VISIT_DEPTH {
            self.cut = true;
            return;
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        let mut names = Vec::new();
        if let Expression::StringLiteral(s) = it.expression.get_inner_expression()
            && let Some(last) = s.value.as_str()
            && chain(&it.object, &mut names)
        {
            names.push(last);
            while names.len() > 1 && names.first().is_some_and(|n| GLOBALS.contains(n)) {
                names.remove(0);
            }
            if let Some(api) = browser_api(&names) {
                self.add(Category::BrowserApi, api, None, it.span);
                return;
            }
        }
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::ObjectPattern(pattern), Some(init)) = (&it.id, &it.init)
            && let Some(names) = path_of(init)
            && matches!(names.as_slice(), ["chrome" | "browser"])
        {
            for property in &pattern.properties {
                if let PropertyKey::StaticIdentifier(key) = &property.key
                    && known_namespace(key.name.as_str())
                {
                    self.add(Category::BrowserApi, label(key.name.as_str()), None, property.span);
                }
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.callee(&it.callee, &it.arguments, it.span, false);
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.callee(&it.callee, &it.arguments, it.span, true);
        walk::walk_new_expression(self, it);
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        match literal_prefix(&it.source) {
            Some(url) => self.remote_import(&url, it.span),
            None => self.add(Category::DynamicExecution, "import() with a computed address", None, it.span),
        }
        walk::walk_import_expression(self, it);
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if let Some(url) = it.source.value.as_str() {
            self.remote_import(url, it.span);
        }
    }
    fn visit_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        if let Some(url) = it.source.value.as_str() {
            self.remote_import(url, it.span);
        }
    }
    fn visit_export_from_declaration(&mut self, it: &ExportFromDeclaration<'a>) {
        if let Some(url) = it.source.value.as_str() {
            self.remote_import(url, it.span);
        }
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left
            && m.property.name == "src"
            && let Some(url) = literal_prefix(&it.right)
            && is_remote(&url)
        {
            let path = url.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
            if path.ends_with(".js") || path.ends_with(".mjs") {
                self.add(Category::RemoteCode, "script address set to a remote file", origin_of(&url), it.span);
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_binding_identifier(&mut self, it: &BindingIdentifier<'a>) {
        let name = it.name.as_str();
        if name.strip_prefix("_0x").is_some_and(|r| r.len() >= 3 && r.bytes().all(|b| b.is_ascii_hexdigit())) {
            self.hex_names += 1;
        }
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        let Some(value) = it.value.as_str() else { return };
        let lower = value.get(..8).unwrap_or(value).to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("wss://") || lower.starts_with("ws://"))
            && let Some(origin) = origin_of(value)
        {
            self.add(Category::UrlLiteral, "address in text", Some(origin), it.span);
        }
        if value.len() >= ENCODED_STRING_BYTES && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b)) {
            self.encoded.get_or_insert(it.span.start);
        }
    }

    fn visit_array_expression(&mut self, it: &oxc_ast::ast::ArrayExpression<'a>) {
        if it.elements.len() >= STRING_TABLE_SIZE
            && it.elements.iter().all(|e| matches!(e.as_expression(), Some(Expression::StringLiteral(_))))
        {
            self.table.get_or_insert(it.span().start);
        }
        walk::walk_array_expression(self, it);
    }
}
