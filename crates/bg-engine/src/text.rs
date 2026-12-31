//! Cleaning of untrusted text before it enters any result.

/// Longest name-like string kept in a result.
pub const MAX_LABEL: usize = 256;

fn is_hidden(c: char) -> bool {
    matches!(c,
        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}'
        | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Length as JavaScript counts it, so both sides apply the same limits.
#[must_use]
pub fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Removes control, zero-width and direction-changing characters, and limits
/// the length to `max` UTF-16 units.
#[must_use]
pub fn clean(input: &str, max: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    for c in input.chars() {
        let c = match c {
            '\n' | '\r' | '\t' => ' ',
            c if c.is_control() || is_hidden(c) => continue,
            c => c,
        };
        if count + c.len_utf16() > max {
            out.push('…');
            break;
        }
        out.push(c);
        count += c.len_utf16();
    }
    out
}

#[must_use]
pub fn label(input: &str) -> String {
    clean(input, MAX_LABEL)
}

/// Reduces a URL-like literal to scheme and host. User info, port, path, query and
/// fragment are dropped because they can hold secrets.
#[must_use]
pub fn origin_only(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://").map_or_else(|| url.strip_prefix("//").map(|r| ("", r)), |(s, r)| Some((s, r)))?;
    if !scheme.is_empty() && !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.*".contains(c)) {
        return None;
    }
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split_inclusive(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return None;
    }
    let host = label(&host.to_lowercase());
    Some(if scheme.is_empty() { format!("//{host}") } else { format!("{}://{host}", scheme.to_lowercase()) })
}
