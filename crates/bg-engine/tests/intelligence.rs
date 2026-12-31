#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::needless_range_loop)]
mod common;
use bg_engine::api::handle;
use common::zip;
use serde_json::{Value, json};

fn call(v: Value) -> Value {
    handle(&v.to_string()).unwrap_or_else(|e| panic!("{e:?}"))
}
fn ext(id: &str, version: &str, permissions: Value, hosts: Value) -> Value {
    json!({"id": id, "name": id, "version": version, "enabled": true, "type": "extension", "installType": "normal", "permissions": permissions, "hostPermissions": hosts, "isSelf": false, "lastKnown": null})
}
fn diff(a: Value, b: Value) -> Value {
    call(json!({"op": "diff_inventories", "before": a, "after": b, "beforeAt": 5}))
}
fn kinds(d: &Value) -> Vec<&str> {
    d["changes"].as_array().unwrap().iter().map(|c| c["kind"].as_str().unwrap()).collect()
}
fn assess(extensions: Value, changes: Value, policies: Value) -> Value {
    call(json!({"op": "assess", "extensions": extensions, "changes": changes, "policies": policies}))
}
fn rules(a: &Value) -> Vec<&str> {
    a["findings"].as_array().unwrap().iter().map(|c| c["ruleId"].as_str().unwrap()).collect()
}
fn package(files: &[(&str, &[u8])]) -> Value {
    use bg_engine::package::{PackageSession, SessionOptions};
    let mut s = PackageSession::open(zip(files), SessionOptions { file_name: "p.zip".into(), ..Default::default() }).unwrap();
    while !s.step().done {}
    bg_engine::api::package_result(s.finish())
}

#[test]
fn requests_with_unknown_operations_or_fields_are_rejected() {
    assert_eq!(handle(r#"{"op":"run"}"#).unwrap_err().code, "request_invalid");
    assert_eq!(handle(r#"{"op":"info","x":1}"#).unwrap_err().code, "request_invalid");
}

#[test]
fn detects_each_kind_of_change() {
    let d = diff(
        json!([ext("a", "1", json!(["tabs"]), json!([])), ext("gone", "1", json!([]), json!([]))]),
        json!([ext("a", "2", json!(["cookies"]), json!(["<all_urls>"])), ext("new", "1", json!([]), json!([]))]),
    );
    let mut k = kinds(&d);
    k.sort_unstable();
    assert_eq!(k, ["installed", "no_longer_reported", "permissions_expanded", "permissions_reduced", "version_changed"]);
    let e = d["changes"].as_array().unwrap().iter().find(|c| c["kind"] == "permissions_expanded").unwrap();
    assert_eq!(e["addedPermissions"], json!(["cookies"]));
    assert_eq!(e["addedHosts"], json!(["<all_urls>"]));
}

#[test]
fn removal_is_never_claimed_from_absence_alone() {
    let d = diff(json!([ext("a", "1", json!([]), json!([]))]), json!([]));
    assert_eq!(d["changes"][0]["kind"], "no_longer_reported");
    assert_eq!(d["changes"][0]["confidence"], "medium");
}

#[test]
fn omitted_permissions_are_not_a_reduction_and_are_remembered() {
    let before = json!([ext("a", "1", json!(["tabs"]), json!(["https://a.com/*"]))]);
    let mut off = ext("a", "1", Value::Null, Value::Null);
    off["enabled"] = json!(false);
    let d = diff(before, json!([off]));
    assert_eq!(kinds(&d), ["disabled"]);
    assert_eq!(d["extensions"][0]["lastKnown"], json!({"permissions": ["tabs"], "hostPermissions": ["https://a.com/*"], "at": 5}));
    // Re-enabled with more access: the comparison uses what was last known.
    let d2 = diff(d["extensions"].clone(), json!([ext("a", "2", json!(["tabs", "history"]), json!(["https://a.com/*"]))]));
    let mut k = kinds(&d2);
    k.sort_unstable();
    assert_eq!(k, ["enabled", "permissions_expanded", "version_changed"]);
}

#[test]
fn equivalent_host_patterns_are_not_an_expansion() {
    let d = diff(
        json!([ext("a", "1", json!([]), json!(["*://*/*"]))]),
        json!([ext("a", "1", json!([]), json!(["*://*/*", "https://x.com/*"]))]),
    );
    assert!(kinds(&d).is_empty(), "{d}");
}

#[test]
fn wide_access_with_page_power_is_a_high_priority_review() {
    let a = assess(json!([ext("a", "1", json!(["cookies", "scripting"]), json!(["<all_urls>"]))]), json!([]), json!([]));
    let f = a["findings"].as_array().unwrap().iter().find(|f| f["ruleId"] == "BG-CMB-001").unwrap();
    assert_eq!(f["severity"], "high");
    assert_eq!(f["nature"], "context_review");
    assert!(!f["evidence"].as_array().unwrap().is_empty() && !f["recommendation"].as_str().unwrap().is_empty());
}

#[test]
fn finding_identifiers_are_stable_and_distinct() {
    let run = || {
        assess(
            json!([ext("a", "1", json!(["cookies"]), json!(["<all_urls>"])), ext("b", "1", json!(["cookies"]), json!(["<all_urls>"]))]),
            json!([]),
            json!([]),
        )
    };
    let ids: Vec<String> = run()["findings"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().into()).collect();
    let again: Vec<String> = run()["findings"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().into()).collect();
    assert_eq!(ids, again);
    assert_eq!(ids.iter().collect::<std::collections::HashSet<_>>().len(), ids.len());
}

#[test]
fn unreported_permissions_become_an_unknown_not_a_pass() {
    let a = assess(json!([ext("a", "1", Value::Null, Value::Null)]), json!([]), json!([]));
    assert_eq!(rules(&a), ["BG-COV-001"]);
    assert_eq!(a["findings"][0]["evidence"][0]["kind"], "unknown");
}

#[test]
fn no_wording_claims_behavior_or_malice() {
    let p = package(&[("manifest.json", br#"{"manifest_version":2,"name":"x","version":"1","permissions":["cookies","<all_urls>","history","proxy","nativeMessaging"],"content_security_policy":"script-src 'self' 'unsafe-eval' https://c.example","externally_connectable":{"ids":["*"]},"web_accessible_resources":["*"]}"#), ("a.js", b"eval(x);fetch('https://a.example');importScripts('https://c.example/a.js');")]);
    let a = assess(
        json!([ext("a", "1", json!(["cookies", "history", "proxy", "debugger", "nativeMessaging"]), json!(["<all_urls>", "file:///*"]))]),
        json!([]),
        json!([]),
    );
    let text = format!("{}{}", p["findings"], a["findings"]).to_lowercase();
    for word in ["malicious", "malware", "stole", "steals", "stolen", "is spying", "has accessed", "has sent", "is safe", "probability"] {
        assert!(!text.contains(word), "{word}");
    }
}

fn policy(when: Value) -> Value {
    json!({"schema": "browserguard.policy/1", "id": "p1", "name": "P", "enabled": true, "rules": [{"id": "r1", "severity": "medium", "when": when}], "exceptions": []})
}

#[test]
fn policies_report_mismatch_pass_and_unknown() {
    let deny = policy(json!({"type": "permission_denied", "permissions": ["cookies"]}));
    let a = assess(
        json!([ext("a", "1", json!(["cookies"]), json!([])), ext("b", "1", json!([]), json!([])), ext("c", "1", Value::Null, Value::Null)]),
        json!([]),
        json!([deny]),
    );
    assert_eq!(a["policyResults"][0], json!({"policyId": "p1", "ruleId": "r1", "mismatches": 1, "excepted": 0, "passes": 1, "unknown": 1}));
    let f = a["findings"].as_array().unwrap().iter().find(|f| f["ruleId"] == "POLICY").unwrap();
    assert_eq!(f["nature"], "policy_mismatch");
}

#[test]
fn an_exception_marks_the_finding_and_keeps_the_evidence() {
    let mut p = policy(json!({"type": "not_approved", "approvedIds": []}));
    p["exceptions"] = json!([{"extensionId": "a", "ruleId": "r1", "reason": "Needed for work"}]);
    let a = assess(json!([ext("a", "1", json!([]), json!([]))]), json!([]), json!([p]));
    let f = a["findings"].as_array().unwrap().iter().find(|f| f["ruleId"] == "POLICY").unwrap();
    assert_eq!(f["exception"], "Needed for work");
    assert!(!f["evidence"].as_array().unwrap().is_empty());
}

#[test]
fn every_policy_condition_works() {
    let e = json!([ext("a", "2", json!(["tabs"]), json!(["*://*/*"]))]);
    let changes = |k: &str| json!([{"kind": k, "extensionId": "a", "name": "a", "fromVersion": "1", "toVersion": "2", "addedPermissions": ["tabs"], "removedPermissions": [], "addedHosts": [], "removedHosts": [], "source": "browser_api", "confidence": "high", "statement": "s"}]);
    for (when, change) in [
        (json!({"type": "not_approved", "approvedIds": ["b"]}), "enabled"),
        (json!({"type": "permission_not_expected", "extensionId": "a", "allowedPermissions": ["storage"]}), "enabled"),
        (json!({"type": "host_scope_exceeds", "maxBreadth": "domain_and_subdomains"}), "enabled"),
        (json!({"type": "install_type", "installTypes": ["normal"]}), "enabled"),
        (json!({"type": "change", "kinds": ["installed"]}), "installed"),
        (json!({"type": "change", "kinds": ["version_changed"]}), "version_changed"),
    ] {
        let a = assess(e.clone(), changes(change), json!([policy(when.clone())]));
        assert!(rules(&a).contains(&"POLICY"), "{when}");
    }
}

#[test]
fn policy_validation_is_strict() {
    let validate = |p: Value| handle(&json!({"op": "validate_policy", "text": p.to_string()}).to_string());
    assert!(validate(policy(json!({"type": "not_approved", "approvedIds": []}))).is_ok());
    assert!(validate(policy(json!({"type": "script", "code": "x"}))).is_err());
    let mut extra = policy(json!({"type": "not_approved", "approvedIds": []}));
    extra["run"] = json!("x");
    assert!(validate(extra).is_err());
    let mut wrong = policy(json!({"type": "not_approved", "approvedIds": []}));
    wrong["schema"] = json!("other/9");
    assert!(validate(wrong).is_err());
    let mut twice = policy(json!({"type": "not_approved", "approvedIds": []}));
    let r = twice["rules"][0].clone();
    twice["rules"].as_array_mut().unwrap().push(r);
    assert!(validate(twice).is_err());
}

#[test]
fn package_rules_cover_declarations_and_code() {
    let p = package(&[("manifest.json", br#"{"manifest_version":3,"name":"x","version":"1","permissions":["history","storage"],"content_scripts":[{"matches":["<all_urls>"],"js":["a.js"]}],"externally_connectable":{"ids":["*"]},"web_accessible_resources":[{"resources":["*"],"matches":["<all_urls>"]}]}"#), ("a.js", b"eval(x);importScripts('https://c.example/a.js');chrome.storage.local.get();chrome.cookies.get({})")]);
    let r = rules(&p);
    for id in ["BG-PKG-001", "BG-PKG-002", "BG-PKG-003", "BG-PKG-004", "BG-PKG-005", "BG-PKG-012", "BG-PKG-013"] {
        assert!(r.contains(&id), "{id} {r:?}");
    }
    let excess = p["findings"].as_array().unwrap().iter().find(|f| f["ruleId"] == "BG-PKG-013").unwrap();
    assert!(excess["evidence"].to_string().contains("history") && !excess["evidence"].to_string().contains("storage"));
    assert_eq!(excess["confidence"], "low");
}

#[test]
fn compares_two_packages() {
    let a = package(&[
        ("manifest.json", br#"{"manifest_version":3,"name":"x","version":"1","permissions":["storage"]}"#),
        ("a.js", b"1"),
        ("old.js", b"1"),
    ]);
    let b = package(&[
        (
            "manifest.json",
            br#"{"manifest_version":3,"name":"x","version":"2","permissions":["storage","tabs"],"host_permissions":["https://*/*"]}"#,
        ),
        ("a.js", b"eval(1)"),
        ("new.js", b"1"),
    ]);
    let c = call(json!({"op": "compare_packages", "before": a["report"], "after": b["report"]}));
    assert_eq!(c["version"], json!({"before": "1", "after": "2"}));
    assert_eq!(c["requiredPermissions"]["added"], json!(["tabs"]));
    assert_eq!(c["requiredHosts"]["added"], json!(["https://*/*"]));
    assert_eq!(c["files"], json!({"added": ["new.js"], "removed": ["old.js"], "changed": ["a.js", "manifest.json"], "truncated": false}));
    assert_eq!(c["references"]["added"], json!(["dynamic_execution: eval"]));
}

#[test]
fn graph_edges_carry_evidence_and_sources_stay_apart() {
    let p = package(&[("manifest.json", br#"{"manifest_version":3,"name":"a","version":"1","permissions":["cookies"],"content_scripts":[{"matches":["https://x.com/*"],"js":["a.js"]}],"browser_specific_settings":{"gecko":{"id":"a"}}}"#), ("a.js", b"chrome.cookies.get({})")]);
    let g = call(
        json!({"op": "build_graph", "extensions": [ext("a", "1", json!(["cookies"]), json!(["https://x.com/*"]))], "packages": [p["report"]], "root": null, "depth": 4, "maxNodes": 500}),
    );
    let edges = g["edges"].as_array().unwrap();
    assert!(
        edges
            .iter()
            .all(|e| e["statement"].as_str().is_some_and(|s| !s.is_empty()) && e["evidence"].is_string() && e["source"].is_string())
    );
    assert!(edges.iter().any(|e| e["relation"] == "granted" && e["evidence"] == "observed"));
    assert!(edges.iter().any(|e| e["relation"] == "declares" && e["evidence"] == "declared"));
    assert!(edges.iter().filter(|e| e["relation"] == "could_reach").all(|e| e["potential"] == true && e["evidence"] == "derived"));
    let link = edges.iter().find(|e| e["relation"] == "claims_same_identifier").unwrap();
    assert!(link["statement"].as_str().unwrap().contains("not proof"));
}

#[test]
fn graph_traversal_is_bounded_and_says_when_it_cut() {
    let many: Vec<Value> = (0..300).map(|i| ext(&format!("e{i}"), "1", json!(["tabs"]), json!([]))).collect();
    let g = call(json!({"op": "build_graph", "extensions": many, "packages": [], "root": null, "depth": 4, "maxNodes": 50}));
    assert_eq!(g["nodes"].as_array().unwrap().len(), 50);
    assert_eq!(g["truncated"], true);
    // From one root, a shared permission leads to others only within the depth.
    let near = call(json!({"op": "build_graph", "extensions": many, "packages": [], "root": "extension:e1", "depth": 1, "maxNodes": 500}));
    assert!(near["nodes"].as_array().unwrap().iter().filter(|n| n["kind"] == "extension").count() == 1);
}

#[test]
fn explains_access() {
    let e = call(json!({"op": "explain_access", "permissions": ["cookies", "madeUp"], "hosts": ["<all_urls>"]}));
    assert_eq!(e["permissions"][0]["sensitivity"], "high");
    assert_eq!(e["permissions"][1]["known"], false);
    assert_eq!(e["hosts"][0]["breadth"], "all_sites");
}

#[test]
fn a_single_manifest_gives_a_labelled_partial_report() {
    let r = call(
        json!({"op": "analyze_manifest", "fileName": "manifest.json", "text": r#"{"manifest_version":3,"name":"x","version":"1","host_permissions":["<all_urls>"]}"#}),
    );
    assert_eq!(r["report"]["format"], "manifest");
    assert_eq!(r["report"]["complete"], false);
    assert_eq!(r["report"]["limitations"][0]["code"], "manifest_only");
    assert_eq!(rules(&r), ["BG-PKG-001"]);
}
