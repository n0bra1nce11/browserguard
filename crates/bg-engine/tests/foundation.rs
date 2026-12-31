use bg_engine::json::{JsonIssue, parse_document};
use bg_engine::limits::Limits;
use bg_engine::patterns::{HostScope, ScopeBreadth, covers};
use bg_engine::text::clean;

#[test]
fn limits_cannot_be_raised_above_ceilings() {
    let l = Limits {
        max_entries: usize::MAX,
        max_json_depth: 9999,
        ..Limits::default()
    }
    .clamped();
    assert_eq!(l.max_entries, 10_000);
    assert_eq!(l.max_json_depth, 64);
}

#[test]
fn default_limits_match_the_documented_values() {
    let l = Limits::default();
    assert_eq!(l.max_input_bytes, 20 * 1024 * 1024);
    assert_eq!(l.max_total_inflated_bytes, 64 * 1024 * 1024);
    assert_eq!(l.max_entries, 5000);
    assert_eq!(l.max_source_bytes, 2 * 1024 * 1024);
}

#[test]
fn clean_strips_control_and_bidi_characters_and_truncates() {
    assert_eq!(clean("a\u{202e}b\u{0}c\nd", 50), "abc d");
    assert_eq!(clean("héllo", 3), "hél…");
}

#[test]
fn json_reports_duplicate_keys_instead_of_hiding_them() {
    let d = parse_document(
        r#"{"permissions":["a"],"permissions":["b"]}"#,
        &Limits::default(),
    )
    .unwrap();
    assert!(
        d.issues
            .contains(&JsonIssue::DuplicateKey("permissions".into()))
    );
    assert_eq!(d.value["permissions"][0], "b");
}

#[test]
fn json_accepts_bom_and_comments_but_not_inside_strings() {
    let d = parse_document(
        "\u{feff}{ // note\n \"u\": \"https://x/*y*/\", /* c */ \"n\": 1 }",
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(d.value["u"], "https://x/*y*/");
    assert!(d.issues.contains(&JsonIssue::CommentsPresent));
}

#[test]
fn json_depth_is_bounded() {
    let deep = format!("{}1{}", "[".repeat(65), "]".repeat(65));
    assert_eq!(
        parse_document(&deep, &Limits::default()).unwrap_err().code,
        "json_too_deep"
    );
    let ok = format!("{}1{}", "[".repeat(64), "]".repeat(64));
    assert!(parse_document(&ok, &Limits::default()).is_ok());
}

#[test]
fn json_errors_are_typed() {
    assert_eq!(
        parse_document("{", &Limits::default()).unwrap_err().code,
        "json_invalid"
    );
    let big = " ".repeat(Limits::default().max_manifest_bytes + 1);
    assert_eq!(
        parse_document(&big, &Limits::default()).unwrap_err().code,
        "json_too_large"
    );
}

#[test]
fn breadth_classification() {
    let b = |s: &str| HostScope::parse(s).breadth;
    assert_eq!(b("<all_urls>"), ScopeBreadth::AllSites);
    assert_eq!(b("*://*/*"), ScopeBreadth::AllSites);
    assert_eq!(b("https://*/*"), ScopeBreadth::AllSites);
    assert_eq!(b("https://*/login"), ScopeBreadth::AllSites);
    assert_eq!(b("*://*.com/*"), ScopeBreadth::BroadSuffix);
    assert_eq!(b("*://*.co.uk/*"), ScopeBreadth::BroadSuffix);
    assert_eq!(
        b("https://*.example.com/*"),
        ScopeBreadth::DomainAndSubdomains
    );
    assert_eq!(b("https://mail.example.com/*"), ScopeBreadth::SingleHost);
    assert_eq!(b("http://localhost/*"), ScopeBreadth::Local);
    assert_eq!(b("http://127.0.0.1:80/*"), ScopeBreadth::Local);
    assert_eq!(b("file:///*"), ScopeBreadth::Files);
    assert_eq!(b("chrome://favicon/"), ScopeBreadth::BrowserPages);
    assert_eq!(b("https://exa*mple.com/*"), ScopeBreadth::Unrecognized);
    assert_eq!(b("tabs"), ScopeBreadth::Unrecognized);
}

#[test]
fn semantic_coverage() {
    let c = |a: &str, b: &str| covers(&HostScope::parse(a), &HostScope::parse(b));
    assert!(c("<all_urls>", "https://a.example.com/*"));
    assert!(c("*://*.example.com/*", "https://a.example.com/x"));
    assert!(c("*://*.example.com/*", "https://example.com/*"));
    assert!(!c("*://*.example.com/*", "https://badexample.com/*"));
    assert!(!c("https://example.com/*", "http://example.com/*"));
    assert!(!c("https://example.com/a/*", "https://example.com/b"));
    assert!(!c("*://*/*", "file:///*"));
    assert!(c("<all_urls>", "file:///*"));
    assert!(c("https://example.com:*/*", "https://example.com:8443/*"));
    assert!(!c("https://example.com:8443/*", "https://example.com/*"));
    // unrecognised text only equals itself
    assert!(c("weird", "weird"));
    assert!(!c("<all_urls>", "weird"));
}
