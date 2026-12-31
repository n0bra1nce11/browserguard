//! Static JavaScript reading based on a real syntax tree. The source is parsed and never run.
//!
//! References are found by syntax. Data flow is not followed: a value copied into another
//! variable is not traced, and unreachable code is reported like any other.
use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentPattern, AssignmentTarget, AssignmentTargetProperty, BindingIdentifier, BindingPattern,
    CallExpression, ComputedMemberExpression, ExportAllDeclaration, ExportFromDeclaration, Expression, FormalParameter, ImportDeclaration,
    ImportExpression, MemberExpression, NewExpression, PropertyKey, Statement, StaticMemberExpression, StringLiteral, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use oxc_syntax::operator::BinaryOperator;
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

pub(crate) fn known_namespace(name: &str) -> bool {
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
        addressed: HashSet::new(),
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
    /// Literals that belong to a larger expression which was already read as an address.
    addressed: HashSet<u32>,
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

/// The value of an expression that is made of literals only.
fn constant(e: &Expression, depth: usize) -> Option<String> {
    if depth == 0 {
        return None;
    }
    match e.get_inner_expression() {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_owned),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first().and_then(|q| q.value.cooked.as_ref()).and_then(|c| c.as_str()).map(str::to_owned)
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            Some(constant(&b.left, depth - 1)? + &constant(&b.right, depth - 1)?)
        }
        _ => None,
    }
}

/// Literal text at the start of an expression.
struct Prefix {
    text: String,
    /// False if a computed part follows.
    whole: bool,
    /// Where the first literal starts.
    at: u32,
}

fn literal_prefix(e: &Expression) -> Option<Prefix> {
    let whole = constant(e, 12);
    let mut current = e.get_inner_expression();
    for _ in 0..200 {
        let text = match current {
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                current = b.left.get_inner_expression();
                continue;
            }
            Expression::StringLiteral(s) => s.value.as_str().map(str::to_owned),
            Expression::TemplateLiteral(t) => {
                t.quasis.first().and_then(|q| q.value.cooked.as_ref()).and_then(|c| c.as_str()).map(str::to_owned)
            }
            _ => None,
        }?;
        let at = current.span().start;
        return Some(match whole {
            Some(text) => Prefix { text, whole: true, at },
            None => Prefix { text, whole: false, at },
        });
    }
    None
}

impl Prefix {
    /// Scheme and host, but only if the host is complete. Otherwise a password or key
    /// in front of `@` could be mistaken for it.
    fn origin(&self) -> Option<String> {
        let url = self.text.trim();
        let ends = url.split_once("//").is_some_and(|(_, rest)| rest.contains(['/', '?', '#', '\\']));
        if self.whole || ends { origin_only(url) } else { None }
    }
}

fn is_remote(url: &str) -> bool {
    let u = url.trim_start().to_ascii_lowercase();
    ["http://", "https://", "//"].iter().any(|p| u.starts_with(p))
}
/// Name of a browser function whose real name is built while the code runs.
pub const COMPUTED: &str = "[computed name]";

/// Names that may be copied from string literals. Other text could be a secret.
fn is_known_name(name: &str) -> bool {
    known_namespace(name)
        || GLOBALS.contains(&name)
        || matches!(
            name,
            "chrome"
                | "browser"
                | "eval"
                | "Function"
                | "constructor"
                | "fetch"
                | "XMLHttpRequest"
                | "WebSocket"
                | "EventSource"
                | "setTimeout"
                | "setInterval"
                | "importScripts"
                | "Worker"
                | "SharedWorker"
                | "WebAssembly"
                | "navigator"
                | "sendBeacon"
        )
}

/// Splits `a.b["c"]` into names, outermost root first. Stops at anything computed.
fn chain(e: &Expression, depth: usize) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut current = e.get_inner_expression();
    for _ in 0..12 {
        match current {
            Expression::Identifier(i) => {
                out.push(i.name.as_str().to_owned());
                out.reverse();
                while out.len() > 1 && out.first().is_some_and(|n| GLOBALS.contains(&n.as_str())) {
                    out.remove(0);
                }
                return Some(out);
            }
            Expression::StaticMemberExpression(m) => {
                out.push(m.property.name.as_str().to_owned());
                current = m.object.get_inner_expression();
            }
            Expression::ComputedMemberExpression(m) => {
                out.push(computed_name(&m.expression)?);
                current = m.object.get_inner_expression();
            }
            Expression::ChainExpression(c) => match c.expression.as_member_expression() {
                Some(MemberExpression::StaticMemberExpression(m)) => {
                    out.push(m.property.name.as_str().to_owned());
                    current = m.object.get_inner_expression();
                }
                Some(MemberExpression::ComputedMemberExpression(m)) => {
                    out.push(computed_name(&m.expression)?);
                    current = m.object.get_inner_expression();
                }
                _ => return None,
            },
            // `(0, eval)` calls the last value.
            Expression::SequenceExpression(s) => current = s.expressions.last()?.get_inner_expression(),
            // `browser ?? chrome` and similar choices between the two API roots.
            Expression::LogicalExpression(l) if depth > 0 && (is_root(&l.left, depth - 1) || is_root(&l.right, depth - 1)) => {
                out.push("chrome".to_owned());
                out.reverse();
                return Some(out);
            }
            Expression::ConditionalExpression(c)
                if depth > 0 && (is_root(&c.consequent, depth - 1) || is_root(&c.alternate, depth - 1)) =>
            {
                out.push("chrome".to_owned());
                out.reverse();
                return Some(out);
            }
            _ => return None,
        }
    }
    None
}

fn computed_name(e: &Expression) -> Option<String> {
    constant(e, 12).map(|n| if is_known_name(&n) { n } else { "?".to_owned() })
}

fn is_root(e: &Expression, depth: usize) -> bool {
    chain(e, depth).is_some_and(|n| matches!(n.as_slice(), [one] if one == "chrome" || one == "browser"))
}

const CHOICES: usize = 3;

fn browser_api(names: &[String]) -> Option<String> {
    let (root, rest) = names.split_first()?;
    let namespace = rest.first()?;
    if !matches!(root.as_str(), "chrome" | "browser") || !known_namespace(namespace) {
        return None;
    }
    Some(label(&rest.iter().take(2).filter(|n| *n != "?").map(String::as_str).collect::<Vec<_>>().join(".")))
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

    fn remote_import(&mut self, url: &Prefix, span: Span) {
        if is_remote(&url.text) {
            self.add(Category::RemoteCode, "import from a remote address", url.origin(), span);
        }
    }

    fn callee(&mut self, callee: &Expression, arguments: &[Argument], span: Span, is_new: bool) {
        let first = argument(arguments, 0);
        let mut first_text = first.and_then(literal_prefix);
        if let Some(mut names) = chain(callee, CHOICES) {
            // `eval.call(…)` and `Reflect.construct(Function, …)` run the same function.
            if names.len() > 1 && names.last().is_some_and(|n| matches!(n.as_str(), "call" | "apply" | "bind")) {
                names.pop();
                first_text = argument(arguments, 1).and_then(literal_prefix);
            }
            if matches!(names.as_slice(), [a, b] if a == "Reflect" && (b == "construct" || b == "apply")) {
                names = first.and_then(|f| chain(f, CHOICES)).unwrap_or_default();
                first_text = None;
            }
            let remote = first_text.as_ref().is_some_and(|t| is_remote(&t.text));
            let origin = first_text.as_ref().filter(|t| t.text.contains("//")).and_then(Prefix::origin);
            match names.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                ["eval"] if !is_new => self.add(Category::DynamicExecution, "eval", None, span),
                ["Function"] => self.add(Category::DynamicExecution, "Function constructor", None, span),
                ["setTimeout" | "setInterval"] if first_text.is_some() => self.add(Category::DynamicExecution, "string timer", None, span),
                ["WebAssembly", method @ ("instantiate" | "compile" | "instantiateStreaming" | "compileStreaming" | "Module")] => {
                    self.add(Category::DynamicExecution, format!("WebAssembly.{method}"), None, span);
                }
                ["importScripts"] => {
                    for a in arguments.iter().filter_map(Argument::as_expression) {
                        if let Some(url) = literal_prefix(a).filter(|u| is_remote(&u.text)) {
                            self.add(Category::RemoteCode, "importScripts from a remote address", url.origin(), span);
                        }
                    }
                }
                ["Worker" | "SharedWorker"] if remote => {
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

    /// Records a member of the browser API. Returns false if it is something else.
    fn member(&mut self, names: &[String], span: Span) -> bool {
        let api = browser_api(names);
        let found = api.is_some();
        if let Some(api) = api {
            self.add(Category::BrowserApi, api, None, span);
        }
        found
    }

    fn namespace(&mut self, name: &str, span: Span) {
        if known_namespace(name) {
            self.add(Category::BrowserApi, label(name), None, span);
        }
    }

    fn key(&mut self, key: &PropertyKey, span: Span) {
        match key {
            PropertyKey::StaticIdentifier(k) => self.namespace(k.name.as_str(), span),
            PropertyKey::StaticStringLiteral(k) | PropertyKey::StringLiteral(k) => {
                self.namespace(k.value.as_str().unwrap_or_default(), span)
            }
            other => match other.as_expression().and_then(|e| constant(e, 12)) {
                Some(name) => self.namespace(&name, span),
                None => self.add(Category::BrowserApi, COMPUTED, None, span),
            },
        }
    }

    /// `const { cookies } = chrome` and the same with default values.
    fn unpack(&mut self, pattern: &BindingPattern, from: &Expression) {
        if let BindingPattern::ObjectPattern(pattern) = pattern
            && is_root(from, CHOICES)
        {
            for p in &pattern.properties {
                self.key(&p.key, p.span);
            }
        }
    }

    fn address(&mut self, url: &Prefix, span: Span) {
        let lower = url.text.get(..8).unwrap_or(&url.text).to_ascii_lowercase();
        if ["http://", "https://", "ws://", "wss://"].iter().any(|s| lower.starts_with(s)) {
            match url.origin() {
                Some(origin) => self.add(Category::UrlLiteral, "address in text", Some(origin), span),
                None if !url.whole => self.add(Category::UrlLiteral, "address built while running", None, span),
                None => {}
            }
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
        if matches!(it, Expression::BinaryExpression(_) | Expression::TemplateLiteral(_))
            && let Some(prefix) = literal_prefix(it)
        {
            self.address(&prefix, it.span());
            self.addressed.insert(prefix.at);
        }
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
        if let Some(mut names) = chain(&it.object, CHOICES) {
            names.push(it.property.name.as_str().to_owned());
            if self.member(&names, it.span) {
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
        if let Some(mut names) = chain(&it.object, CHOICES) {
            match computed_name(&it.expression) {
                Some(last) => {
                    names.push(last);
                    if self.member(&names, it.span) {
                        return;
                    }
                }
                None if is_root(&it.object, CHOICES) => self.add(Category::BrowserApi, COMPUTED, None, it.span),
                None => {}
            }
        }
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let Some(init) = &it.init {
            self.unpack(&it.id, init);
        }
        walk::walk_variable_declarator(self, it);
    }
    fn visit_formal_parameter(&mut self, it: &FormalParameter<'a>) {
        if let Some(init) = &it.initializer {
            self.unpack(&it.pattern, init);
        }
        walk::walk_formal_parameter(self, it);
    }
    fn visit_assignment_pattern(&mut self, it: &AssignmentPattern<'a>) {
        self.unpack(&it.left, &it.right);
        walk::walk_assignment_pattern(self, it);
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
            Some(url) if !url.text.trim().is_empty() => self.remote_import(&url, it.span),
            _ => self.add(Category::DynamicExecution, "import() with a computed address", None, it.span),
        }
        walk::walk_import_expression(self, it);
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if let Some(text) = it.source.value.as_str() {
            self.remote_import(&Prefix { text: text.to_owned(), whole: true, at: 0 }, it.span);
        }
    }
    fn visit_export_all_declaration(&mut self, it: &ExportAllDeclaration<'a>) {
        if let Some(text) = it.source.value.as_str() {
            self.remote_import(&Prefix { text: text.to_owned(), whole: true, at: 0 }, it.span);
        }
    }
    fn visit_export_from_declaration(&mut self, it: &ExportFromDeclaration<'a>) {
        if let Some(text) = it.source.value.as_str() {
            self.remote_import(&Prefix { text: text.to_owned(), whole: true, at: 0 }, it.span);
        }
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if let AssignmentTarget::ObjectAssignmentTarget(target) = &it.left
            && is_root(&it.right, CHOICES)
        {
            for p in &target.properties {
                match p {
                    AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(i) => self.namespace(i.binding.name.as_str(), i.span),
                    AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => self.key(&p.name, p.span),
                }
            }
        }
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left
            && m.property.name == "src"
            && let Some(url) = literal_prefix(&it.right)
            && is_remote(&url.text)
        {
            let path = url.text.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
            if path.ends_with(".js") || path.ends_with(".mjs") {
                self.add(Category::RemoteCode, "script address set to a remote file", url.origin(), it.span);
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
        if !self.addressed.contains(&it.span.start) {
            self.address(&Prefix { text: value.to_owned(), whole: true, at: it.span.start }, it.span);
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
