//! Tag-level scan of packaged pages. It is not a full HTML parser, so one rule keeps it
//! honest: every `<script` in a page is either read, or the page is marked as cut.
use std::collections::HashSet;

use serde::Serialize;

use crate::text::origin_only;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HtmlReport {
    pub file: String,
    pub local_scripts: u32,
    pub inline_scripts: u32,
    pub event_handlers: u32,
    pub remote_scripts: Vec<String>,
}

/// Code written directly in a page, with the line where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inline {
    pub line: u32,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub report: HtmlReport,
    /// Script addresses inside the package, after the page's base address was applied.
    pub local: Vec<String>,
    pub inline: Vec<Inline>,
    /// True if something was left out, or if a browser could read the page differently.
    pub cut: bool,
    foreign_charset: bool,
}

const MAX_INLINE: usize = 500;
const MAX_ORIGINS: usize = 100;
const MAX_LOCAL: usize = 2000;
const MAX_ATTRIBUTES: usize = 200;
const MAX_BASE: usize = 4096;
/// Elements whose content is text in HTML.
const RAW: [&str; 8] = ["textarea", "title", "style", "xmp", "iframe", "noembed", "noframes", "noscript"];

fn find(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle)).map(|i| from + i)
}

/// Resolves the character references that matter for addresses and short code.
/// The flag is false if one was left that a browser might resolve.
fn decode(value: &str) -> (String, bool) {
    let mut out = String::with_capacity(value.len());
    let mut sure = true;
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        let (before, tail) = rest.split_at(at);
        out.push_str(before);
        let body = tail.get(1..).unwrap_or_default();
        let (c, length) = reference(body).unwrap_or_else(|| {
            let name = body.bytes().take_while(u8::is_ascii_alphanumeric).count();
            // `&b=` is the usual way to write a second query value.
            sure &= !body.starts_with('#') && (name == 0 || matches!(body.as_bytes().get(name), None | Some(b'=')));
            ('&', 0)
        });
        out.push(c);
        rest = body.get(length..).unwrap_or_default();
    }
    out.push_str(rest);
    (out, sure)
}

fn reference(body: &str) -> Option<(char, usize)> {
    if let Some(number) = body.strip_prefix('#') {
        let hex = number.starts_with(['x', 'X']);
        let digits = if hex { number.get(1..)? } else { number };
        let length = digits.bytes().take_while(|b| if hex { b.is_ascii_hexdigit() } else { b.is_ascii_digit() }).count();
        let code = u32::from_str_radix(digits.get(..length)?, if hex { 16 } else { 10 }).ok()?;
        // Browsers replace these control characters with others.
        if code == 0 || (0x80..0xa0).contains(&code) {
            return None;
        }
        let end = 1 + usize::from(hex) + length;
        return Some((char::from_u32(code)?, end + usize::from(body.as_bytes().get(end) == Some(&b';'))));
    }
    const NAMED: [(&str, char); 13] = [
        ("amp;", '&'),
        ("quot;", '"'),
        ("apos;", '\''),
        ("lt;", '<'),
        ("gt;", '>'),
        ("sol;", '/'),
        ("bsol;", '\\'),
        ("colon;", ':'),
        ("period;", '.'),
        ("lpar;", '('),
        ("rpar;", ')'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
    ];
    NAMED.iter().find(|(n, _)| body.starts_with(n)).map(|(n, c)| (*c, n.len()))
}

/// Brings an address into the form that a browser would use.
fn address(value: &str) -> String {
    let kept: String = value.chars().filter(|c| !matches!(c, '\t' | '\r' | '\n')).collect();
    let trimmed = kept.trim_matches(|c: char| c <= ' ');
    let lower = trimmed.get(..8).unwrap_or(trimmed).to_ascii_lowercase();
    for scheme in ["https:", "http:"] {
        if lower.starts_with(scheme) {
            let rest = trimmed.get(scheme.len()..).unwrap_or_default().trim_start_matches(['/', '\\']);
            return format!("{scheme}//{}", rest.replace('\\', "/"));
        }
    }
    trimmed.replace('\\', "/")
}

struct Attribute {
    /// In lower case, as HTML reads it.
    name: String,
    value: String,
    /// False if a browser could see another name or value here.
    sure: bool,
}
struct Tag {
    attributes: Vec<Attribute>,
    /// Ends with `/>`, which closes an element in XML.
    empty: bool,
    dropped: bool,
    after: usize,
}
impl Tag {
    /// The first attribute of a name counts, as in a browser.
    fn find(&self, name: &str) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.name == name)
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.find(name).map(|a| a.value.as_str())
    }
}

/// Reads attributes until the closing `>`.
fn attributes(b: &[u8], mut at: usize) -> Tag {
    let mut out: Vec<Attribute> = Vec::new();
    let mut dropped = false;
    let byte = |i: usize| b.get(i).copied();
    let text = |from: usize, to: usize| String::from_utf8_lossy(b.get(from..to).unwrap_or_default()).into_owned();
    while let Some(c) = byte(at) {
        if c == b'>' {
            return Tag { attributes: out, after: at + 1, empty: at > 0 && byte(at - 1) == Some(b'/'), dropped };
        }
        if c.is_ascii_whitespace() || c == b'/' {
            at += 1;
            continue;
        }
        // An equals sign without a name begins one.
        let start = at;
        at += 1;
        while byte(at).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b'=' | b'>' | b'/')) {
            at += 1;
        }
        let written = text(start, at);
        let name = written.to_ascii_lowercase();
        while byte(at).is_some_and(|c| c.is_ascii_whitespace()) {
            at += 1;
        }
        let mut value = String::new();
        if byte(at) == Some(b'=') {
            at += 1;
            while byte(at).is_some_and(|c| c.is_ascii_whitespace()) {
                at += 1;
            }
            let from;
            if let Some(quote @ (b'"' | b'\'')) = byte(at) {
                at += 1;
                from = at;
                while byte(at).is_some_and(|c| c != quote) {
                    at += 1;
                }
                value = text(from, at);
                at += 1;
            } else {
                from = at;
                while byte(at).is_some_and(|c| !c.is_ascii_whitespace() && c != b'>') {
                    at += 1;
                }
                value = text(from, at);
            }
        }
        let important = matches!(name.as_str(), "src" | "href" | "xlink:href" | "type" | "srcdoc") || name.starts_with("on");
        if out.len() < MAX_ATTRIBUTES || (important && out.len() < 10 * MAX_ATTRIBUTES) {
            let (value, sure) = decode(&value);
            out.push(Attribute { sure: sure && written == name, name, value });
        } else {
            dropped = true;
        }
    }
    Tag { attributes: out, after: at, empty: false, dropped }
}

/// Position after a comment that starts at `open`.
fn comment_end(b: &[u8], open: usize) -> usize {
    let body = open + 4;
    if b.get(body) == Some(&b'>') {
        return body + 1;
    }
    if b.get(body..body + 2) == Some(b"->") {
        return body + 2;
    }
    let mut at = body;
    while let Some(i) = find(b, at, b"--") {
        if b.get(i + 2) == Some(&b'>') {
            return i + 3;
        }
        if b.get(i + 2..i + 4) == Some(b"!>") {
            return i + 4;
        }
        at = i + 1;
    }
    b.len()
}

/// Whether a character set gives the same text as UTF-8 for this page.
fn is_plain_charset(name: &str, source: &[u8]) -> bool {
    let name = name.trim_matches(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'')).to_ascii_lowercase();
    matches!(name.as_str(), "" | "utf-8" | "utf8")
        || (source.is_ascii() && matches!(name.as_str(), "us-ascii" | "ascii" | "iso-8859-1" | "latin1" | "windows-1252"))
}

/// The character set named in `text/html; charset=...` or in an XML declaration.
fn charset_after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let rest = text.get(text.to_ascii_lowercase().find(key)? + key.len()..)?.trim_start().strip_prefix('=')?.trim_start();
    let rest = rest.trim_start_matches(['"', '\'']);
    rest.split(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ';' | '?')).next()
}

fn runs_as_code(kind: Option<&str>) -> bool {
    kind.is_none_or(|k| {
        let k = k.trim().to_ascii_lowercase();
        k.is_empty() || k == "module" || ["javascript", "ecmascript", "jscript", "livescript"].iter().any(|n| k.contains(n))
    })
}

#[must_use]
pub fn scan(file: &str, source: &[u8]) -> Page {
    let wide = |decode: fn([u8; 2]) -> u16| -> Vec<u8> {
        let units: Vec<u16> = source.as_chunks::<2>().0.iter().copied().map(decode).collect();
        String::from_utf16_lossy(&units).into_bytes()
    };
    let decoded = match source {
        [0xff, 0xfe, ..] => Some(wide(u16::from_le_bytes)),
        [0xfe, 0xff, ..] => Some(wide(u16::from_be_bytes)),
        _ => None,
    };
    let source = decoded.as_deref().unwrap_or(source);
    let (mut page, mut seen) = walk(file, source, true);
    // In XML, and inside SVG and MathML, these elements hold markup. Both readings are combined.
    let xml = !file.rsplit('.').next().is_some_and(|e| ["html", "htm"].iter().any(|h| e.eq_ignore_ascii_case(h)));
    if xml || find(source, 0, b"<svg").is_some() || find(source, 0, b"<math").is_some() {
        let (other, more) = walk(file, source, false);
        seen.extend(more);
        let (a, b) = (&mut page.report, &other.report);
        a.local_scripts = a.local_scripts.max(b.local_scripts);
        a.inline_scripts = a.inline_scripts.max(b.inline_scripts);
        a.event_handlers = a.event_handlers.max(b.event_handlers);
        for origin in &b.remote_scripts {
            if !a.remote_scripts.contains(origin) {
                a.remote_scripts.push(origin.clone());
            }
        }
        for l in other.local {
            if !page.local.contains(&l) {
                page.local.push(l);
            }
        }
        for i in other.inline {
            if !page.inline.contains(&i) {
                page.inline.push(i);
            }
        }
        page.cut |= other.cut;
        page.foreign_charset |= other.foreign_charset;
    }
    // Entities and style sheets can create markup. Control characters can hide it from this scan.
    page.cut |= source.contains(&0)
        || source.contains(&0x1b)
        || find(source, 0, b"<!entity").is_some()
        || find(source, 0, b"<?xml-stylesheet").is_some()
        || openers(source).any(|at| !seen.contains(&at));
    // Text in another character set can change addresses. That matters only if there are any.
    if mentions_script(source) {
        let declaration = source.starts_with(b"<?xml").then(|| source.split(|c| *c == b'>').next()).flatten().map(String::from_utf8_lossy);
        page.cut |= std::str::from_utf8(source).is_err()
            || page.foreign_charset
            || declaration
                .is_some_and(|d| charset_after(&d, "encoding").is_some_and(|c| decoded.is_none() && !is_plain_charset(c, source)));
    }
    let r = &mut page.report;
    r.remote_scripts.sort();
    page.cut |= r.remote_scripts.len() > MAX_ORIGINS || page.inline.len() > MAX_INLINE;
    r.remote_scripts.truncate(MAX_ORIGINS);
    page.inline.truncate(MAX_INLINE);
    page
}

/// Every place where a script element could begin, whatever surrounds it.
fn openers(source: &[u8]) -> impl Iterator<Item = usize> {
    source.iter().enumerate().filter(|(_, c)| **c == b'<').map(|(i, _)| i).filter(|i| is_script(name_at(source, i + 1)))
}

/// Whether a file contains anything that could begin a script element.
#[must_use]
pub fn mentions_script(source: &[u8]) -> bool {
    openers(source).next().is_some()
}

fn name_at(source: &[u8], from: usize) -> &[u8] {
    let rest = source.get(from..).unwrap_or_default();
    let end = rest.iter().position(|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>' | b'<')).unwrap_or(rest.len());
    rest.get(..end).unwrap_or_default()
}

/// SVG scripts are named `svg:script` when a prefix is used.
fn is_script(name: &[u8]) -> bool {
    name.len()
        .checked_sub(6)
        .is_some_and(|at| name.get(at..).is_some_and(|n| n.eq_ignore_ascii_case(b"script")) && (at == 0 || name.get(at - 1) == Some(&b':')))
}

/// Position of the end tag of a text element. A longer name does not end it.
fn end_tag(source: &[u8], mut at: usize, name: &str) -> usize {
    let tag = format!("</{name}");
    while let Some(i) = find(source, at, tag.as_bytes()) {
        at = i + tag.len();
        if source.get(at).is_none_or(|c| c.is_ascii_whitespace() || matches!(c, b'/' | b'>')) {
            return i;
        }
    }
    source.len()
}

/// Whether an address names its own scheme or host.
fn is_absolute(address: &str) -> bool {
    address.starts_with("//")
        || address.split_once(':').is_some_and(|(s, _)| {
            s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        })
}

/// Whether an absolute address has an ordinary host name.
fn names_a_site(address: &str) -> bool {
    origin_only(address).is_some_and(|o| {
        !o.contains("-extension:") && o.rsplit('/').next().is_some_and(|host| host.contains(['.', '[']) || host == "localhost")
    })
}

/// Returns the page and the position of every script element that was read.
fn walk(file: &str, source: &[u8], raw_text: bool) -> (Page, HashSet<usize>) {
    let mut seen = HashSet::new();
    let mut r = HtmlReport { file: file.to_owned(), local_scripts: 0, inline_scripts: 0, event_handlers: 0, remote_scripts: Vec::new() };
    let (mut local, mut inline, mut cut, mut foreign_charset) = (Vec::new(), Vec::new(), false, false);
    let nested = [b"<template".as_slice(), b"<svg", b"<math"].iter().any(|t| find(source, 0, t).is_some());
    let mut base = String::new();
    let (mut line, mut counted) = (1u32, 0usize);
    let mut line_at = |at: usize| {
        let new = source.get(counted..at).map_or(0, |s| s.iter().filter(|b| **b == b'\n').count());
        line = line.saturating_add(u32::try_from(new).unwrap_or(u32::MAX));
        counted = counted.max(at);
        line
    };
    let mut at = 0;
    while let Some(open) = source.get(at..).and_then(|s| s.iter().position(|c| *c == b'<')).map(|i| at + i) {
        if source.get(open..open + 4) == Some(b"<!--") {
            at = comment_end(source, open);
            continue;
        }
        let next = source.get(open + 1).copied();
        if matches!(next, Some(b'!' | b'?' | b'/')) {
            // End tags can carry attributes. Everything else here is a comment up to the next `>`.
            at = if next == Some(b'/') && source.get(open + 2).is_some_and(u8::is_ascii_alphabetic) {
                attributes(source, open + 2).after
            } else {
                source.get(open..).and_then(|s| s.iter().position(|c| *c == b'>')).map_or(source.len(), |i| open + i + 1)
            };
            continue;
        }
        if !next.is_some_and(|c| c.is_ascii_alphabetic()) {
            at = open + 1;
            continue;
        }
        let name = name_at(source, open + 1);
        let end = open + 1 + name.len();
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        let tag = attributes(source, end);
        at = tag.after;
        // A page inside an attribute is not read.
        cut |= tag.dropped || tag.attributes.iter().any(|a| a.name == "srcdoc");
        for a in tag.attributes.iter().filter(|a| a.name.len() > 2 && a.name.starts_with("on")) {
            r.event_handlers = r.event_handlers.saturating_add(1);
            if inline.len() <= MAX_INLINE {
                inline.push(Inline { line: line_at(open), code: a.value.clone() });
            }
        }
        if name == "base" && base.is_empty() {
            let Some(href) = tag.find("href") else { continue };
            base = address(&href.value);
            // Only a plain folder outside other markup means the same to every reader.
            let own = is_absolute(&base) && !names_a_site(&base);
            cut |= !base.is_empty() && (!href.sure || nested || own || base.contains("..") || base.contains(['?', '#']));
            if base.len() > MAX_BASE {
                base.clear();
                cut = true;
            }
            continue;
        }
        if name == "meta" || is_script(name.as_bytes()) {
            let content = tag.get("content").and_then(|c| charset_after(c, "charset"));
            foreign_charset |= tag.get("charset").into_iter().chain(content).any(|c| !is_plain_charset(c, source));
        }
        if raw_text && RAW.contains(&name.as_str()) {
            at = end_tag(source, at, &name);
            continue;
        }
        if !is_script(name.as_bytes()) {
            continue;
        }
        seen.insert(open);
        let body = at;
        if raw_text || !tag.empty {
            at = end_tag(source, at, &name);
        }
        // HTML uses `src` and SVG uses `href`. All that are present are read.
        let named: Vec<&Attribute> = ["src", "href", "xlink:href"].iter().filter_map(|n| tag.find(n)).collect();
        cut |= named.iter().any(|a| !a.sure)
            || tag.attributes.iter().any(|a| a.name.starts_with('=') || (a.name.ends_with(":href") && a.name != "xlink:href"));
        let addresses: Vec<String> = named.iter().map(|a| address(&a.value)).collect();
        if tag.get("src").is_none() && (addresses.is_empty() || at > body) {
            r.inline_scripts = r.inline_scripts.saturating_add(1);
            if runs_as_code(tag.get("type")) && inline.len() <= MAX_INLINE {
                let code = String::from_utf8_lossy(source.get(body..at).unwrap_or_default()).into_owned();
                inline.push(Inline { line: line_at(body), code });
            }
        }
        for src in addresses {
            let full = if is_absolute(&src) || base.is_empty() { src } else { join(&base, &src) };
            if !is_absolute(&full) {
                r.local_scripts = r.local_scripts.saturating_add(1);
                if local.len() < MAX_LOCAL {
                    local.push(full);
                } else {
                    cut = true;
                }
                continue;
            }
            // The package can name itself, or a host that only the browser knows.
            cut |= !names_a_site(&full);
            match origin_only(&full) {
                Some(origin) if origin.contains("-extension:") => {}
                Some(origin) if r.remote_scripts.contains(&origin) => {}
                Some(origin) if r.remote_scripts.len() <= MAX_ORIGINS => r.remote_scripts.push(origin),
                Some(_) => cut = true,
                // `data:` and similar addresses hold the code themselves.
                None => {
                    r.inline_scripts = r.inline_scripts.saturating_add(1);
                    cut = true;
                }
            }
        }
    }
    (Page { report: r, local, inline, cut, foreign_charset }, seen)
}

fn join(base: &str, path: &str) -> String {
    if path.starts_with('/') {
        let host_end = base.find("//").and_then(|i| base.get(i + 2..)?.find('/').map(|e| i + 2 + e));
        return if base.contains("//") {
            format!("{}{path}", base.get(..host_end.unwrap_or(base.len())).unwrap_or(base))
        } else {
            path.to_owned()
        };
    }
    match base.rsplit_once('/') {
        Some((folder, _)) if !folder.ends_with('/') => format!("{folder}/{path}"),
        _ if base.contains("//") => format!("{base}/{path}"),
        Some((folder, _)) => format!("{folder}/{path}"),
        None => path.to_owned(),
    }
}

/// The package path that a page address points to, in lower case.
#[must_use]
pub fn resolve(root: &str, page: &str, address: &str) -> String {
    let path = address.split(['?', '#']).next().unwrap_or_default();
    let mut bytes = Vec::with_capacity(path.len());
    let raw = path.as_bytes();
    let mut at = 0;
    while let Some(b) = raw.get(at) {
        let hex = (*b == b'%').then(|| path.get(at + 1..at + 3)).flatten().and_then(|h| u8::from_str_radix(h, 16).ok());
        bytes.push(hex.unwrap_or(*b));
        at += if hex.is_some() { 3 } else { 1 };
    }
    let path = String::from_utf8_lossy(&bytes).into_owned();
    let folder = page.rsplit_once('/').map_or("", |(f, _)| f);
    let full = path.strip_prefix('/').map_or_else(|| format!("{folder}/{path}"), |p| format!("{root}{p}"));
    let mut parts: Vec<&str> = Vec::new();
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{resolve, scan};
    #[test]
    fn counts_scripts_and_ignores_comments_and_script_bodies() {
        let r = scan("a", b"<!-- <script src='https://no.example/x.js'> --><SCRIPT SRC=//cdn.example/a.js></SCRIPT><script>'<script src=https://no.example>'</script><script src=\"a.js\"></script><p onclick='x()'>").report;
        assert_eq!((r.local_scripts, r.inline_scripts, r.event_handlers), (1, 1, 1));
        assert_eq!(r.remote_scripts, ["//cdn.example"]);
    }
    #[test]
    fn unfinished_markup_ends_cleanly() {
        for s in ["<", "<script", "<script src=", "<script src='", "<!--", "<!---", "<a b='", "<base href=", "<title>", "&#", "<a on='&#x"]
        {
            assert!(scan("a", s.as_bytes()).report.remote_scripts.is_empty());
        }
    }
    #[test]
    fn paths_resolve_like_in_a_browser() {
        assert_eq!(resolve("", "o/p.html", "b%20c.JS?v#x"), "o/b c.js");
        assert_eq!(resolve("x/", "x/o/p.html", "/a.js"), "x/a.js");
        assert_eq!(resolve("", "p.html", "../../a/./b/../c.js"), "a/c.js");
    }
}
