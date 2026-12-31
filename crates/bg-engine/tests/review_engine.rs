//! Regression tests for confirmed findings of the engine review.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod common;
use bg_engine::package::{PackageSession, SessionOptions};
use common::zip;
use serde_json::{Value, json};

const MANIFEST: &[u8] = br#"{"manifest_version":3,"name":"x","version":"1"}"#;

fn open(bytes: Vec<u8>) -> Result<PackageSession, String> {
    PackageSession::open(bytes, SessionOptions { file_name: "p.zip".into(), ..Default::default() }).map_err(|e| e.code.to_owned())
}
fn package(files: &[(&str, &[u8])]) -> Value {
    let mut s = open(zip(files)).unwrap();
    while !s.step().done {}
    bg_engine::api::package_result(s.finish())
}
fn page(html: &[u8]) -> Value {
    package(&[("manifest.json", MANIFEST), ("p.html", html)])
}
fn manifest(v: Value) -> Value {
    package(&[("manifest.json", v.to_string().as_bytes())])["report"].clone()
}
fn finding<'a>(a: &'a Value, rule: &str) -> &'a Value {
    a["findings"].as_array().unwrap().iter().find(|f| f["ruleId"] == rule).unwrap_or(&Value::Null)
}
/// `category:name[@origin]` of everything found in one script.
fn references(source: &str) -> Vec<String> {
    let p = package(&[("manifest.json", MANIFEST), ("a.js", source.as_bytes())]);
    names(&p["report"]["scripts"][0])
}
fn names(script: &Value) -> Vec<String> {
    script["references"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| match r["origin"].as_str() {
            Some(o) => format!("{}@{o}", r["name"].as_str().unwrap()),
            None => r["name"].as_str().unwrap().to_owned(),
        })
        .collect()
}

#[test]
fn archives_that_other_programs_read_differently_are_refused() {
    let good = zip(&[("manifest.json", MANIFEST)]);
    let end = good.len() - 22;
    // A second archive hides in the comment. Its own end record does not reach the end of the file.
    let mut hidden = zip(&[("manifest.json", MANIFEST), ("evil.js", b"eval(1)")]);
    hidden.push(0);
    let mut comment = good.clone();
    let length = u16::try_from(hidden.len()).unwrap().to_le_bytes();
    comment[end + 20..end + 22].copy_from_slice(&length);
    comment.extend(&hidden);
    // Bytes between the directory and its end record shift every offset in some programs.
    let gap = [&good[..end], b"some other bytes", &good[end..]].concat();
    // A ZIP64 locator points some programs to another directory.
    let mut locator = vec![0x50, 0x4b, 6, 7];
    locator.extend([0u8; 16]);
    let zip64 = [&good[..end], &locator, &good[end..]].concat();
    for (name, bytes) in [("comment", comment), ("gap", gap), ("zip64", zip64)] {
        assert!(open(bytes).is_err(), "{name}");
    }
    // An ordinary comment is fine.
    let mut plain = good;
    plain[end + 20] = 5;
    plain.extend(b"hello");
    assert!(open(plain).is_ok());
}

#[test]
fn a_script_is_read_whatever_its_name_is() {
    let p = package(&[
        ("manifest.json", br#"{"manifest_version":3,"name":"x","version":"1","options_page":"o/p.html","content_scripts":[{"matches":["https://a.example/*"],"js":["c.data"]}]}"#),
        ("o/p.html", b"<script src='b%20c.dat?v=1'></script><script src=../up.TXT></script><script src=/root></script>"),
        ("o/b c.dat", b"eval(x)"),
        ("up.TXT", b"chrome.cookies.getAll({})"),
        ("root", b"new Function(x)"),
        ("c.data", b"fetch(u)"),
        ("notes.txt", b"eval(not a script"),
    ]);
    let files: Vec<&str> = p["report"]["scripts"].as_array().unwrap().iter().map(|s| s["file"].as_str().unwrap()).collect();
    assert_eq!(files, ["c.data", "o/b c.dat", "root", "up.TXT"]);
    assert_eq!(p["report"]["complete"], true);
}

#[test]
fn inline_code_in_pages_is_read() {
    let p = page(b"<p>\n<script>\n eval(x);</script><script type=application/json>{\"a\":1}</script><b onclick='fetch(&quot;https://evil.example/&quot;)'>");
    let s = &p["report"]["scripts"][0];
    assert_eq!(s["file"], "p.html");
    assert_eq!(names(s), ["eval", "fetch@https://evil.example", "address in text@https://evil.example"]);
    assert_eq!(s["references"][0]["line"], 3);
    assert_eq!(p["report"]["complete"], true);
    let broken = page(b"<script>this is not code</script>");
    assert_eq!(broken["report"]["complete"], false);
}

#[test]
fn remote_scripts_cannot_hide_from_the_page_scan() {
    let many: String = (0..201).map(|i| format!("a{i} ")).collect();
    let utf16: Vec<u8> =
        [0xff, 0xfe].into_iter().chain("<script src=https://h.example/x.js></script>".encode_utf16().flat_map(u16::to_le_bytes)).collect();
    let cases: Vec<Vec<u8>> = [
        "<!--><script src=https://h.example/x.js></script>",
        "<!-- x --!><script src=https://h.example/x.js></script>",
        "<script src='https:&#47;&#x2f;h.example/x.js'></script>",
        "<script src='https&colon;//h.example/x.js'></script>",
        "<script src='https:\\\\h.example\\x.js'></script>",
        "<script src='http:/h.example/x.js'></script>",
        "<script src='ht\ntps:/\t/h.example/x.js'></script>",
        "<base href='https://h.example/'><script src=x.js></script>",
        "<title><!--</title><script src=https://h.example/x.js></script>",
        "<style><a b='</style><script src=https://h.example/x.js></script>",
        "<svg></svg><style><!--</style><script src=https://h.example/x.js></script>",
        "<svg><style><script href=https://h.example/x.js></script></style></svg>",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .chain([format!("<script {many} src=https://h.example/x.js></script>").into_bytes(), utf16])
    .collect();
    for html in cases {
        let p = page(&html);
        assert!(!finding(&p, "BG-PKG-002").is_null(), "{}", String::from_utf8_lossy(&html));
    }
    assert!(finding(&page(b"<textarea><script src=https://h.example/x.js></script></textarea>"), "BG-PKG-002").is_null());
}

#[test]
fn many_remote_scripts_stay_bounded() {
    let html: String = (0..100).map(|i| format!("<script src=https://h{i}.example/></script>")).collect();
    let list: Vec<String> = (0..300).map(|i| format!("{i}.html")).collect();
    let mut files = vec![("manifest.json", MANIFEST)];
    files.extend(list.iter().map(|n| (n.as_str(), html.as_bytes())));
    let p = package(&files);
    let total: usize = p["report"]["html"].as_array().unwrap().iter().map(|h| h["remoteScripts"].as_array().unwrap().len()).sum();
    assert!(total <= 1000, "{total}");
    assert_eq!(p["report"]["complete"], false);
}

#[test]
fn hosts_under_the_wrong_key_are_not_called_access() {
    let m = manifest(json!({"manifest_version": 3, "name": "x", "version": "1", "permissions": ["tabs", "https://*/*"]}));
    assert_eq!(m["manifest"]["hosts"]["required"], json!([]));
    assert!(m["manifest"]["limitations"].to_string().contains("ignored_hosts"));
    let m = manifest(
        json!({"manifest_version": 2, "name": "x", "version": "1", "permissions": ["https://a.example/*"], "host_permissions": ["<all_urls>"]}),
    );
    assert_eq!(m["manifest"]["hosts"]["required"].as_array().unwrap().len(), 1);
}

#[test]
fn known_permissions_survive_a_padded_list() {
    let mut list: Vec<String> = (0..1500).map(|i| format!("pad{i}")).collect();
    list.extend(["cookies".into(), "debugger".into()]);
    let m = manifest(json!({"manifest_version": 3, "name": "x", "version": "1", "permissions": list}));
    let kept = m["manifest"]["permissions"]["required"].to_string();
    assert!(kept.contains("cookies") && kept.contains("debugger"));
    assert_eq!(m["complete"], false);
}

#[test]
fn common_direct_forms_are_found() {
    for (source, expected) in [
        ("(0,eval)('x')", "eval"),
        ("eval.call(null,x)", "eval"),
        ("Function.apply(null,x)", "Function constructor"),
        ("Reflect.construct(Function,x)", "Function constructor"),
        ("chrome[`debugger`].attach()", "debugger.attach"),
        ("chrome['debu'+'gger'].attach()", "debugger.attach"),
        ("(globalThis.browser ?? chrome).cookies.getAll()", "cookies.getAll"),
        ("(typeof browser==='undefined'?chrome:browser).cookies.getAll()", "cookies.getAll"),
        ("import(`${u}`)", "import() with a computed address"),
        ("import(''+u)", "import() with a computed address"),
        ("const u=`https://evil.example/c`", "address in text@https://evil.example"),
        ("({cookies:d}=chrome)", "cookies"),
        ("({cookies}=chrome)", "cookies"),
        ("function f({cookies}=chrome){}", "cookies"),
        ("const {'cookies':d}=chrome", "cookies"),
        ("chrome[k].getAll()", "[computed name]"),
    ] {
        let found = references(source);
        assert!(found.iter().any(|f| f == expected), "{source}: {found:?}");
    }
}

#[test]
fn an_unknown_function_name_prevents_the_unused_permission_claim() {
    let m = br#"{"manifest_version":3,"name":"x","version":"1","permissions":["cookies"]}"#;
    let p = |code: &[u8]| package(&[("manifest.json", m), ("a.js", code)]);
    assert!(!finding(&p(b"let a=1"), "BG-PKG-013").is_null());
    assert!(finding(&p(b"chrome[k].getAll()"), "BG-PKG-013").is_null());
}

#[test]
fn source_text_does_not_leak_through_names_and_addresses() {
    for source in [
        "chrome.runtime['sk_live_SECRET']",
        "fetch('https://sk_live_abcdef'+'@h.example')",
        "x('https://sk_live_abcdef'+y)",
        "x(`https://sk_live_abcdef${y}`)",
    ] {
        let found = references(source).join(" ");
        assert!(!found.contains("sk_live"), "{found}");
    }
    assert!(references("fetch('https://h.example/'+x)").contains(&"fetch@https://h.example".to_owned()));
}

#[test]
fn manifest_details_are_resolved_or_stated() {
    let m = br#"{"manifest_version":3,"name":"__MSG_appName__","version":"1","default_locale":"en"}"#;
    let p = package(&[("manifest.json", m), ("_locales/en/messages.json", br#"{"APPNAME":{"message":"Real name"}}"#)]);
    assert_eq!(p["report"]["manifest"]["name"], "Real name");
    let p = package(&[("manifest.json", m)]);
    assert!(p["report"]["limitations"].to_string().contains("name_not_resolved"));
    let m = manifest(
        json!({"manifest_version": 3, "name": "x", "version": "1", "background": {"service_worker": "a.js", "page": "b.html", "scripts": ["c.js"]},
        "content_security_policy": {"extension_pages": "script-src 'self' localhost:3000; script-src-elem https://e.example", "sandbox": "sandbox allow-scripts; script-src 'unsafe-eval'"},
        "content_scripts": [{"matches": ["https://a.example/*"], "js": ["d.js"], "include_globs": ["*x*"]}]}),
    );
    assert_eq!(m["manifest"]["background"]["files"], json!(["a.js", "c.js", "b.html"]));
    assert_eq!(m["manifest"]["csp"]["remoteScriptOrigins"], json!(["https://e.example", "localhost:3000"]));
    assert!(m["manifest"]["limitations"].to_string().contains("include_globs"));
}
