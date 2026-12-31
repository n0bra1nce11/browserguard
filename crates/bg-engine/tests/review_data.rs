//! Regression tests for confirmed findings of the data and assessment review.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod common;
use bg_engine::api::handle;
use common::zip;
use serde_json::{Value, json};

fn call(v: Value) -> Value {
    handle(&v.to_string()).unwrap_or_else(|e| panic!("{e:?}"))
}
fn ext(id: &str, permissions: Value, hosts: Value) -> Value {
    json!({"id": id, "name": id, "version": "1", "enabled": true, "type": "extension", "installType": "normal", "permissions": permissions, "hostPermissions": hosts, "isSelf": false, "lastKnown": null})
}
fn assess(extensions: Value, changes: Value, policies: Value) -> Value {
    call(json!({"op": "assess", "extensions": extensions, "changes": changes, "policies": policies}))
}
fn finding<'a>(a: &'a Value, rule: &str) -> &'a Value {
    a["findings"].as_array().unwrap().iter().find(|f| f["ruleId"] == rule).unwrap_or(&Value::Null)
}
fn policy(when: Value) -> Value {
    json!({"schema": "browserguard.policy/1", "id": "p", "name": "P", "enabled": true, "rules": [{"id": "r", "severity": "high", "when": when}], "exceptions": []})
}
fn change(kind: &str, id: &str, at: u64) -> Value {
    json!({"kind": kind, "extensionId": id, "name": id, "fromVersion": "1", "toVersion": "1", "addedPermissions": [], "removedPermissions": [], "addedHosts": [], "removedHosts": [], "source": "browser_api", "confidence": "high", "statement": "Changed.", "at": at})
}
fn manifest(v: Value) -> Value {
    call(json!({"op": "analyze_manifest", "fileName": "manifest.json", "text": v.to_string()}))
}
fn package(files: &[(&str, &[u8])]) -> Value {
    use bg_engine::package::{PackageSession, SessionOptions};
    let mut s = PackageSession::open(zip(files), SessionOptions { file_name: "p.zip".into(), ..Default::default() }).unwrap();
    while !s.step().done {}
    bg_engine::api::package_result(s.finish())
}

#[test]
fn one_invalid_policy_does_not_stop_the_assessment() {
    let mut bad = policy(json!({"type": "permission_denied", "permissions": ["tabs"]}));
    bad["id"] = json!("bad");
    bad["name"] = json!(" ");
    let good = policy(json!({"type": "permission_denied", "permissions": ["debugger"]}));
    let a = assess(json!([ext("a", json!(["debugger"]), json!([]))]), json!([]), json!([bad, good]));
    assert!(!finding(&a, "BG-PRM-001").is_null());
    assert!(!finding(&a, "POLICY").is_null());
    assert_eq!(a["policyProblems"][0]["policyId"], "bad");
}

#[test]
fn text_length_is_counted_like_in_the_browser() {
    let mut p = policy(json!({"type": "permission_denied", "permissions": ["tabs"]}));
    p["exceptions"] = json!([{"extensionId": "a", "ruleId": "r", "reason": "अ".repeat(500)}]);
    call(json!({"op": "validate_policy", "text": p.to_string()}));
    p["exceptions"][0]["reason"] = json!("अ".repeat(501));
    assert!(handle(&json!({"op": "validate_policy", "text": p.to_string()}).to_string()).is_err());
    let m = manifest(json!({"manifest_version": 3, "version": "1", "name": "😀".repeat(400)}));
    assert!(m["report"]["manifest"]["name"].as_str().unwrap().encode_utf16().count() <= 300);
}

#[test]
fn new_access_changes_the_fingerprint_but_not_the_identifier() {
    let get = |p: Value| finding(&assess(json!([ext("a", p, json!([]))]), json!([]), json!([])), "BG-PRM-001").clone();
    let (before, after) = (get(json!(["history"])), get(json!(["history", "debugger"])));
    assert_eq!(before["id"], after["id"]);
    assert_ne!(before["fingerprint"], after["fingerprint"]);
    assert_eq!(before["fingerprint"], get(json!(["history"]))["fingerprint"]);
    // Values beyond the displayed ones count as well.
    let hosts = |last: &str| {
        let mut h: Vec<String> = (0..14).map(|i| format!("https://*/{i:02}*")).collect();
        h.push(last.to_owned());
        finding(&assess(json!([ext("a", json!([]), json!(h))]), json!([]), json!([])), "BG-ACC-001")["fingerprint"].clone()
    };
    assert_ne!(hosts("https://*/y*"), hosts("https://*/z*"));
}

#[test]
fn an_exception_does_not_cover_later_evidence() {
    let when = json!({"type": "permission_denied", "permissions": ["tabs", "debugger"]});
    let first = finding(&assess(json!([ext("a", json!(["tabs"]), json!([]))]), json!([]), json!([policy(when.clone())])), "POLICY").clone();
    let mut p = policy(when);
    p["exceptions"] = json!([{"extensionId": "a", "ruleId": "r", "reason": "ok", "fingerprint": first["fingerprint"]}]);
    let same = assess(json!([ext("a", json!(["tabs"]), json!([]))]), json!([]), json!([p.clone()]));
    assert_eq!(finding(&same, "POLICY")["exception"], "ok");
    assert_eq!((&same["policyResults"][0]["mismatches"], &same["policyResults"][0]["excepted"]), (&json!(0), &json!(1)));
    let more = assess(json!([ext("a", json!(["tabs", "debugger"]), json!([]))]), json!([]), json!([p]));
    assert!(finding(&more, "POLICY").get("exception").is_none());
}

#[test]
fn a_repeated_change_is_a_new_finding() {
    let at = |t| {
        finding(&assess(json!([ext("a", json!([]), json!([]))]), json!([change("disabled", "a", t)]), json!([])), "BG-CHG-005")["id"]
            .clone()
    };
    assert_ne!(at(1), at(2));
}

#[test]
fn a_change_policy_covers_items_that_are_gone() {
    let p = policy(json!({"type": "change", "kinds": ["removed", "no_longer_reported"]}));
    let a = assess(json!([ext("a", json!([]), json!([]))]), json!([change("removed", "gone", 3)]), json!([p]));
    assert_eq!(finding(&a, "POLICY")["subject"]["id"], "gone");
}

#[test]
fn required_sensitive_permissions_of_a_package_are_reported() {
    let m =
        manifest(json!({"manifest_version": 3, "name": "x", "version": "1", "permissions": ["debugger", "nativeMessaging", "history"]}));
    assert_eq!(finding(&m, "BG-PKG-015")["severity"], "high");
    let m = manifest(
        json!({"manifest_version": 3, "name": "x", "version": "1", "permissions": ["scripting"], "host_permissions": ["<all_urls>"]}),
    );
    assert_eq!(finding(&m, "BG-PKG-016")["severity"], "high");
    assert!(finding(&m, "BG-PKG-001").is_null());
}

#[test]
fn access_rules_match_what_the_browser_allows() {
    let all = json!(["<all_urls>"]);
    let a = assess(json!([ext("a", json!(["declarativeNetRequest"]), all.clone())]), json!([]), json!([]));
    assert_eq!(finding(&a, "BG-CMB-001")["severity"], "high");
    // Without access to all sites, page permissions are still named.
    let a = assess(json!([ext("a", json!(["cookies", "userScripts"]), json!(["https://mail.example/*"]))]), json!([]), json!([]));
    assert!(finding(&a, "BG-PRM-001")["evidence"][0]["statement"].as_str().unwrap().contains("cookies"));
    let mut off = ext("a", json!(["scripting"]), all.clone());
    let on = finding(&assess(json!([off.clone()]), json!([]), json!([])), "BG-CMB-001").clone();
    off["enabled"] = json!(false);
    let a = assess(json!([off]), json!([]), json!([]));
    let f = finding(&a, "BG-CMB-001");
    assert_eq!(f["severity"], "medium");
    assert_eq!(f["fingerprint"], on["fingerprint"]);
    assert!(f["limitations"].to_string().contains("turned off"));
}

#[test]
fn functions_that_need_no_permission_are_not_called_conflicting() {
    let m = br#"{"manifest_version":3,"name":"x","version":"1","background":{"service_worker":"a.js"}}"#;
    let p = package(&[
        ("manifest.json", m),
        ("a.js", b"chrome.management.getSelf(); chrome.tabs.create({}); chrome.management.uninstallSelf()"),
    ]);
    assert!(finding(&p, "BG-PKG-012").is_null());
    let g = call(json!({"op": "build_graph", "extensions": [], "packages": [p["report"]], "root": null, "depth": 5, "maxNodes": 500}));
    assert!(!g["edges"].as_array().unwrap().iter().any(|e| e["kind"] == "needs"), "{g}");
}

#[test]
fn a_shortened_manifest_list_is_partial_and_keeps_the_widest_pattern() {
    let mut hosts: Vec<String> = (0..1100).map(|i| format!("https://h{i}.example/*")).collect();
    hosts.push("<all_urls>".into());
    let m = manifest(json!({"manifest_version": 3, "name": "x", "version": "1", "host_permissions": hosts}));
    assert_eq!(m["report"]["complete"], false);
    assert!(!finding(&m, "BG-COV-003").is_null());
    assert!(!finding(&m, "BG-PKG-001").is_null());
}

#[test]
fn results_stay_within_the_stored_limits() {
    let page = br#"<script src="https://cdn.example/a.js"></script>"#;
    let names: Vec<String> = (0..260).map(|i| format!("p{i}.html")).collect();
    let m = json!({"manifest_version": 2, "name": "x", "version": "1", "background": {"scripts": (0..1000).map(|i| format!("{i}.js")).collect::<Vec<_>>(), "service_worker": "w.js"},
        "content_scripts": (0..200).map(|_| json!({"matches": 1, "js": 2, "css": 3, "exclude_matches": 4, "all_frames": 5})).collect::<Vec<_>>(),
        "web_accessible_resources": (0..12).map(|i| format!("{}*{i}", "x".repeat(1000))).collect::<Vec<_>>()})
    .to_string();
    let mut files: Vec<(&str, &[u8])> = vec![("manifest.json", m.as_bytes())];
    files.extend(names.iter().map(|n| (n.as_str(), page.as_slice())));
    let p = package(&files);
    for f in p["findings"].as_array().unwrap() {
        assert!(f["evidence"].as_array().unwrap().len() <= 50);
        assert!(f["evidence"].as_array().unwrap().iter().all(|e| e["statement"].as_str().unwrap().encode_utf16().count() <= 4000));
    }
    assert!(finding(&p, "BG-PKG-002")["limitations"].to_string().contains("first 50"));
    assert!(p["report"]["manifest"]["limitations"].as_array().unwrap().len() <= 200);
    assert!(p["report"]["manifest"]["background"]["files"].as_array().unwrap().len() <= 1000);
}

#[test]
fn equal_access_written_differently_is_not_a_change() {
    let d = |a: Value, b: Value| {
        call(json!({"op": "diff_inventories", "before": [ext("a", json!([]), a)], "after": [ext("a", json!([]), b)], "beforeAt": 5}))["changes"].as_array().unwrap().len()
    };
    assert_eq!(d(json!(["http://*/*", "https://*/*"]), json!(["*://*/*"])), 0);
    assert_eq!(d(json!(["http://*/*"]), json!(["*://*/*"])), 1);
}

#[test]
fn unknown_patterns_and_lookalike_hosts_are_not_harmless() {
    let p = policy(json!({"type": "host_scope_exceeds", "maxBreadth": "single_host"}));
    let a = assess(json!([ext("a", json!([]), json!(["*://*.corp.*/*"]))]), json!([]), json!([p]));
    assert_eq!(a["policyResults"][0]["unknown"], 1);
    let h = call(json!({"op": "explain_access", "permissions": [], "hosts": ["https://127.evil.example/*", "http://127.0.0.1/*"]}));
    assert_eq!((&h["hosts"][0]["breadth"], &h["hosts"][1]["breadth"]), (&json!("single_host"), &json!("local")));
}

#[test]
fn a_chosen_extension_does_not_pull_in_others_through_shared_access() {
    let list = json!([ext("a", json!(["tabs"]), json!([])), ext("b", json!(["tabs"]), json!([]))]);
    let g = call(json!({"op": "build_graph", "extensions": list, "packages": [], "root": "extension:a", "depth": 5, "maxNodes": 500}));
    let nodes: Vec<&str> = g["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap()).collect();
    assert!(nodes.contains(&"extension:a") && !nodes.contains(&"extension:b"), "{nodes:?}");
}
