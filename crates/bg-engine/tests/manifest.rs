#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::needless_range_loop)]
use bg_engine::evidence::EvidenceKind;
use bg_engine::limits::Limits;
use bg_engine::manifest::analyze;
use bg_engine::patterns::ScopeBreadth;

fn run(text: &str) -> bg_engine::manifest::ManifestReport {
    analyze(text, &Limits::default()).unwrap()
}

#[test]
fn reads_a_full_mv3_manifest() {
    let r = run(r#"{
      "manifest_version": 3, "name": "Demo", "version": "1.2", "permissions": ["tabs", "storage"],
      "optional_permissions": ["history"], "host_permissions": ["https://*.example.com/*"],
      "optional_host_permissions": ["<all_urls>"],
      "content_scripts": [{"matches": ["*://*/*"], "js": ["a.js"], "all_frames": true, "world": "MAIN"}],
      "background": {"service_worker": "bg.js", "type": "module"},
      "web_accessible_resources": [{"resources": ["*"], "matches": ["<all_urls>"]}],
      "externally_connectable": {"matches": ["https://a.example/*"], "ids": ["*"]},
      "content_security_policy": {"extension_pages": "script-src 'self'; object-src 'self'"},
      "update_url": "https://u:p@up.example/x?k=secret"
    }"#);
    assert_eq!(r.manifest_version, Some(3));
    assert_eq!(r.permissions.required, ["storage", "tabs"]);
    assert_eq!(r.permissions.optional, ["history"]);
    assert_eq!(r.hosts.required[0].breadth, ScopeBreadth::DomainAndSubdomains);
    assert_eq!(r.hosts.optional[0].breadth, ScopeBreadth::AllSites);
    assert_eq!(r.content_scripts[0].matches[0].breadth, ScopeBreadth::AllSites);
    assert!(r.content_scripts[0].all_frames && r.content_scripts[0].main_world);
    assert_eq!(r.background.as_ref().unwrap().kind, "service_worker");
    assert!(r.external.as_ref().unwrap().any_extension);
    assert_eq!(r.update_origin.as_deref(), Some("https://up.example"));
    assert!(!serde_json::to_string(&r).unwrap().contains("secret"));
    assert!(r.evidence.iter().all(|e| matches!(e.kind, EvidenceKind::Declared | EvidenceKind::Conflicting | EvidenceKind::Unknown)));
}

#[test]
fn separates_mv2_hosts_from_api_permissions() {
    let r = run(
        r#"{"manifest_version":2,"name":"x","version":"1","permissions":["tabs","http://*/*","<all_urls>"],"optional_permissions":["https://a.com/*","cookies"]}"#,
    );
    assert_eq!(r.permissions.required, ["tabs"]);
    assert_eq!(r.hosts.required.len(), 2);
    assert_eq!(r.hosts.optional.len(), 1);
    assert_eq!(r.permissions.optional, ["cookies"]);
}

#[test]
fn unknown_keys_and_wrong_types_become_limitations_not_errors() {
    let r =
        run(r#"{"manifest_version":"3","name":7,"version":null,"permissions":"tabs","content_scripts":{"a":1},"made_up":{"deep":[1]}}"#);
    assert_eq!(r.manifest_version, None);
    let codes: Vec<_> = r.limitations.iter().map(|l| l.code.as_str()).collect();
    assert!(codes.contains(&"unexpected_type"));
    assert_eq!(r.unsupported_keys, ["made_up"]);
}

#[test]
fn duplicate_keys_are_reported_as_conflicting() {
    let r = run(r#"{"manifest_version":3,"name":"a","version":"1","permissions":["storage"],"permissions":["tabs"]}"#);
    assert!(r.evidence.iter().any(|e| e.kind == EvidenceKind::Conflicting && e.statement.contains("permissions")));
}

#[test]
fn a_manifest_must_be_an_object() {
    assert_eq!(analyze("[]", &Limits::default()).unwrap_err().code, "manifest_not_object");
}

#[test]
fn weak_policies_are_described() {
    let r = run(
        r#"{"manifest_version":2,"name":"a","version":"1","content_security_policy":"script-src 'self' 'unsafe-eval' https://cdn.example/x.js?sig=abc; object-src 'self'"}"#,
    );
    let csp = r.csp.unwrap();
    assert!(csp.allows_eval);
    assert_eq!(csp.remote_script_origins, ["https://cdn.example"]);
    assert!(!serde_json::to_string(&csp).unwrap().contains("sig=abc"));
}
