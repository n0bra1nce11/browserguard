//! Tag-level scan of packaged HTML pages. It is not a full HTML parser.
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

fn find(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle)).map(|i| from + i)
}

/// Reads attributes until the closing `>`. Returns them and the position after the tag.
fn attributes(b: &[u8], mut at: usize) -> (Vec<(String, String)>, usize) {
    let mut out = Vec::new();
    let byte = |i: usize| b.get(i).copied();
    let text = |from: usize, to: usize| String::from_utf8_lossy(b.get(from..to).unwrap_or_default()).into_owned();
    while let Some(c) = byte(at) {
        if c == b'>' {
            return (out, at + 1);
        }
        if c.is_ascii_whitespace() || c == b'/' || c == b'=' {
            at += 1;
            continue;
        }
        let start = at;
        while byte(at).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, b'=' | b'>' | b'/')) {
            at += 1;
        }
        let name = text(start, at).to_ascii_lowercase();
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
        if out.len() < 200 {
            out.push((name, value));
        }
    }
    (out, at)
}

#[must_use]
pub fn scan(file: &str, source: &[u8]) -> HtmlReport {
    let mut r = HtmlReport { file: file.to_owned(), local_scripts: 0, inline_scripts: 0, event_handlers: 0, remote_scripts: Vec::new() };
    let mut at = 0;
    while let Some(open) = source.get(at..).and_then(|s| s.iter().position(|c| *c == b'<')).map(|i| at + i) {
        if source.get(open..open + 4) == Some(b"<!--") {
            at = find(source, open + 4, b"-->").map_or(source.len(), |i| i + 3);
            continue;
        }
        let mut end = open + 1;
        while source.get(end).is_some_and(u8::is_ascii_alphanumeric) {
            end += 1;
        }
        if end == open + 1 {
            at = open + 1;
            continue;
        }
        let script = source.get(open + 1..end).is_some_and(|n| n.eq_ignore_ascii_case(b"script"));
        let (attrs, after) = attributes(source, end);
        at = after;
        r.event_handlers += u32::try_from(attrs.iter().filter(|(n, _)| n.len() > 2 && n.starts_with("on")).count()).unwrap_or(u32::MAX);
        if !script {
            continue;
        }
        match attrs.iter().find(|(n, _)| n == "src").map(|(_, v)| v.trim()) {
            Some(src) if src.contains("//") => {
                if let Some(origin) = origin_only(src)
                    && !r.remote_scripts.contains(&origin)
                    && r.remote_scripts.len() < 100
                {
                    r.remote_scripts.push(origin);
                }
            }
            Some(_) => r.local_scripts += 1,
            None => r.inline_scripts += 1,
        }
        at = find(source, at, b"</script").unwrap_or(source.len());
    }
    r.remote_scripts.sort();
    r
}

#[cfg(test)]
mod tests {
    use super::scan;
    #[test]
    fn counts_scripts_and_ignores_comments_and_script_bodies() {
        let r = scan("a", b"<!-- <script src='https://no.example/x.js'> --><SCRIPT SRC=//cdn.example/a.js></SCRIPT><script>'<script src=https://no.example>'</script><script src=\"a.js\"></script><p onclick='x()'>");
        assert_eq!((r.local_scripts, r.inline_scripts, r.event_handlers), (1, 1, 1));
        assert_eq!(r.remote_scripts, ["//cdn.example"]);
    }
    #[test]
    fn unfinished_markup_ends_cleanly() {
        for s in ["<", "<script", "<script src=", "<script src='", "<!--", "<a b='"] {
            assert!(scan("a", s.as_bytes()).remote_scripts.is_empty());
        }
    }
}
