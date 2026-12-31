//! WebExtension match patterns: classification and semantic coverage.
use serde::{Deserialize, Serialize};

use crate::text::label;

/// How much of the web a pattern can match. Ordered from narrow to wide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeBreadth {
    Unrecognized,
    Local,
    BrowserPages,
    SingleHost,
    DomainAndSubdomains,
    Files,
    BroadSuffix,
    AllSites,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostScope {
    pub pattern: String,
    pub breadth: ScopeBreadth,
    #[serde(skip)]
    parts: Option<Parts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Parts {
    scheme: String,
    host: Host,
    port: Option<String>,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    /// `<all_urls>`
    Everything,
    Any,
    Suffix(String),
    Exact(String),
    None,
}

const WEB_SCHEMES: [&str; 3] = ["*", "http", "https"];
/// Common two-label public suffixes. The list is a review aid and is not complete.
const TWO_LABEL_SUFFIXES: [&str; 24] = [
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "co.in",
    "gov.in",
    "com.br",
    "com.cn",
    "com.mx",
    "co.nz",
    "co.za",
    "com.sg",
    "com.tr",
    "co.kr",
    "com.tw",
    "com.hk",
    "github.io",
    "web.app",
    "blogspot.com",
    "herokuapp.com",
];

impl HostScope {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let pattern = label(raw);
        if raw == "<all_urls>" {
            let parts = Parts {
                scheme: "<all>".into(),
                host: Host::Everything,
                port: None,
                path: "/*".into(),
            };
            return Self {
                pattern,
                breadth: ScopeBreadth::AllSites,
                parts: Some(parts),
            };
        }
        match parse_parts(raw) {
            Some(parts) => Self {
                pattern,
                breadth: breadth(&parts),
                parts: Some(parts),
            },
            None => Self {
                pattern,
                breadth: ScopeBreadth::Unrecognized,
                parts: None,
            },
        }
    }

    /// Whether the text is shaped like a host pattern rather than an API name.
    #[must_use]
    pub fn looks_like_pattern(raw: &str) -> bool {
        raw == "<all_urls>" || raw.contains("://")
    }
}

fn parse_parts(raw: &str) -> Option<Parts> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || !(scheme == "*"
            || scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-'))
    {
        return None;
    }
    let slash = rest.find('/')?;
    let (authority, path) = rest.split_at_checked(slash)?;
    if scheme == "file" {
        return Some(Parts {
            scheme: "file".into(),
            host: Host::None,
            port: None,
            path: path.to_owned(),
        });
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (h, tail) = authority.split_at_checked(end + 1)?;
        (h, tail.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if let Some(p) = port
        && p != "*"
        && (p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let host = host.to_lowercase();
    let host = if host == "*" {
        Host::Any
    } else if let Some(suffix) = host.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return None;
        }
        Host::Suffix(suffix.to_owned())
    } else if host.is_empty() || host.contains('*') {
        return None;
    } else {
        Host::Exact(host)
    };
    Some(Parts {
        scheme: scheme.to_lowercase(),
        host,
        port: port.map(str::to_owned),
        path: path.to_owned(),
    })
}

fn is_local(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with("127.")
        || host == "[::1]"
}

fn breadth(p: &Parts) -> ScopeBreadth {
    if p.scheme == "file" {
        return ScopeBreadth::Files;
    }
    if !WEB_SCHEMES.contains(&p.scheme.as_str())
        && !matches!(p.scheme.as_str(), "ws" | "wss" | "ftp")
    {
        return ScopeBreadth::BrowserPages;
    }
    match &p.host {
        Host::Everything | Host::Any => ScopeBreadth::AllSites,
        Host::Suffix(s) if is_local(s) => ScopeBreadth::Local,
        Host::Suffix(s) if !s.contains('.') || TWO_LABEL_SUFFIXES.contains(&s.as_str()) => {
            ScopeBreadth::BroadSuffix
        }
        Host::Suffix(_) => ScopeBreadth::DomainAndSubdomains,
        Host::Exact(h) if is_local(h) => ScopeBreadth::Local,
        Host::Exact(_) => ScopeBreadth::SingleHost,
        Host::None => ScopeBreadth::Unrecognized,
    }
}

/// True when every URL matched by `b` is also matched by `a`. Conservative: when
/// this cannot be shown, the answer is false.
#[must_use]
pub fn covers(a: &HostScope, b: &HostScope) -> bool {
    if a.pattern == b.pattern {
        return true;
    }
    let (Some(pa), Some(pb)) = (&a.parts, &b.parts) else {
        return false;
    };
    if pa.host == Host::Everything {
        return matches!(
            pb.scheme.as_str(),
            "*" | "http" | "https" | "file" | "ftp" | "ws" | "wss"
        );
    }
    let scheme = pa.scheme == pb.scheme
        || (pa.scheme == "*" && matches!(pb.scheme.as_str(), "http" | "https"));
    let host = match (&pa.host, &pb.host) {
        (Host::None, Host::None) => true,
        (Host::Any, Host::Any | Host::Suffix(_) | Host::Exact(_)) => true,
        (Host::Suffix(x), Host::Suffix(y) | Host::Exact(y)) => {
            y == x
                || y.strip_suffix(x.as_str())
                    .is_some_and(|head| head.ends_with('.'))
        }
        (Host::Exact(x), Host::Exact(y)) => x == y,
        _ => false,
    };
    // A pattern without a port matches every port.
    let port = match (&pa.port, &pb.port) {
        (None, _) => true,
        (Some(x), _) if x == "*" => true,
        (Some(x), Some(y)) => x == y,
        (Some(_), None) => false,
    };
    let path = pa.path == "/*"
        || pa.path == pb.path
        || pa
            .path
            .strip_suffix('*')
            .is_some_and(|prefix| !prefix.contains('*') && pb.path.starts_with(prefix));
    scheme && host && port && path
}
