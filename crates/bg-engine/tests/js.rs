#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::needless_range_loop)]
use bg_engine::js::{Category, JsReport, analyze};
use bg_engine::limits::Limits;

fn run(s: &str) -> JsReport {
    analyze(s, &Limits::default())
}
fn has(r: &JsReport, c: Category, name: &str) -> bool {
    r.references.iter().any(|x| x.category == c && x.name == name)
}

#[test]
fn finds_browser_api_references_by_syntax() {
    let r = run(
        "chrome.tabs.query({}); window.chrome.cookies.getAll({}); browser['history'].search({}); const {scripting} = chrome; chrome?.downloads?.download({});",
    );
    for n in ["tabs.query", "cookies.getAll", "history.search", "scripting", "downloads.download"] {
        assert!(has(&r, Category::BrowserApi, n), "{n}: {:?}", r.references);
    }
}

#[test]
fn ignores_the_same_text_in_strings_and_comments() {
    let r = run("// chrome.tabs.query()\nconst s = 'eval(1) chrome.cookies.get'; /* new Function('x') */");
    assert!(r.parsed);
    assert!(r.references.is_empty(), "{:?}", r.references);
}

#[test]
fn an_unrelated_object_called_browser_is_not_reported() {
    assert!(run("var browser = {name: 1}; browser.name; browser.version.major").references.is_empty());
}

#[test]
fn finds_dynamic_execution() {
    let r = run(
        "eval(x); window.eval(y); new Function('a', b); Function('c')(); setTimeout('go()', 1); setTimeout(() => {}, 1); import(name); (()=>{}).constructor('return 1')(); WebAssembly.instantiate(b)",
    );
    for n in [
        "eval",
        "Function constructor",
        "string timer",
        "import() with a computed address",
        "constructor call with a string",
        "WebAssembly.instantiate",
    ] {
        assert!(has(&r, Category::DynamicExecution, n), "{n}: {:?}", r.references);
    }
    assert_eq!(r.references.iter().find(|x| x.name == "string timer").unwrap().count, 1);
}

#[test]
fn finds_remote_code_and_keeps_only_the_origin() {
    let r = run(
        "import 'https://cdn.example/a.js?key=SECRET'; import('https://two.example/b.js'); importScripts('//three.example/c.js'); export {q} from 'https://six.example/e.js'; el.src = 'https://four.example/d.js?t=SECRET'; img.src='https://five.example/i.png'",
    );
    let origins: Vec<_> = r.references.iter().filter(|x| x.category == Category::RemoteCode).filter_map(|x| x.origin.as_deref()).collect();
    for o in ["https://cdn.example", "https://two.example", "//three.example", "https://four.example"] {
        assert!(origins.contains(&o), "{o} {origins:?}");
    }
    assert!(!origins.contains(&"https://five.example"));
    assert!(!serde_json::to_string(&r).unwrap().contains("SECRET"));
}

#[test]
fn finds_communication_references() {
    let r = run(
        "fetch(`https://api.example/${id}`); new WebSocket('wss://ws.example/x'); navigator.sendBeacon('https://b.example/'); new XMLHttpRequest()",
    );
    let net: Vec<_> =
        r.references.iter().filter(|x| x.category == Category::Network).map(|x| (x.name.as_str(), x.origin.as_deref())).collect();
    assert!(net.contains(&("fetch", Some("https://api.example"))), "{net:?}");
    assert!(net.contains(&("WebSocket", Some("wss://ws.example"))));
    assert!(net.contains(&("sendBeacon", Some("https://b.example"))));
    assert!(net.contains(&("XMLHttpRequest", None)));
}

#[test]
fn obfuscation_indicators_need_real_volume() {
    let names: String = (0..40).map(|i| format!("var _0x{i:04x}={i};")).collect();
    assert!(run(&names).references.iter().any(|x| x.category == Category::Obfuscation));
    assert!(!run("var _0xabcd = 1").references.iter().any(|x| x.category == Category::Obfuscation));
}

#[test]
fn locations_are_one_based_lines_and_columns() {
    let r = run("\n  eval(1)");
    assert_eq!((r.references[0].line, r.references[0].column), (2, 3));
}

#[test]
fn invalid_source_is_reported_as_not_parsed() {
    let r = run("function ( { ");
    assert!(!r.parsed);
    assert!(r.limitations.iter().any(|l| l.code == "syntax_not_supported"));
}

#[test]
fn deep_nesting_is_refused_before_parsing() {
    for s in [
        "(".repeat(100_000),
        "[".repeat(100_000),
        "{".repeat(100_000),
        "`${".repeat(50_000),
        "!".repeat(100_000),
        "a=>".repeat(100_000),
        "a?b:".repeat(100_000),
        "if(a)".repeat(100_000),
        "a=".repeat(100_000),
        "new ".repeat(100_000),
        "a**".repeat(100_000),
        "typeof ".repeat(100_000),
        "b:".repeat(100_000),
        "async ()=>".repeat(50_000),
        "else if(a);".repeat(10),
        "do ".repeat(100_000),
        "for(;;)".repeat(100_000),
        "- ".repeat(100_000),
        "yield ".repeat(100_000),
        "while(1)".repeat(100_000),
        "with(a)".repeat(100_000),
        "await ".repeat(100_000),
        "class A extends ".repeat(50_000),
        "...".repeat(50_000),
    ] {
        let r = run(&s);
        assert!(!r.parsed || r.limitations.iter().any(|l| l.code == "nesting_limit"), "{}", &s[..20.min(s.len())]);
    }
}

#[test]
fn long_flat_expressions_are_still_analyzed() {
    let r = run(&format!("eval(1); x = {}", vec!["'a'"; 3000].join("+")));
    assert!(r.parsed);
    assert!(has(&r, Category::DynamicExecution, "eval"));
}

#[test]
fn reference_count_is_bounded_and_says_so() {
    let s: String = (0..1000).map(|i| format!("fetch('https://h{i}.example/');")).collect();
    let r = run(&s);
    assert!(r.references.len() <= Limits::default().max_references_per_file);
    assert!(r.limitations.iter().any(|l| l.code == "reference_limit"));
}

#[test]
fn type_casts_cannot_make_the_parser_repeat_its_work() {
    // The parser reads these as TypeScript, and tries every level twice.
    for unit in [
        "x as[[([{[",
        "x as&[[([{[",
        "x as A|[[([{[",
        "x as/**/[[([{[",
        "x satisfies[[([{[",
        "x as[[([{[a&\\\\/",
        "x as[[([{[a\\/",
        "x as[[([{[a\u{1}/",
    ] {
        let start = std::time::Instant::now();
        let r = analyze(&unit.repeat(17), &Limits::default());
        assert!(start.elapsed().as_millis() < 1000, "{unit}");
        assert_eq!(r.limitations[0].code, "nesting_limit", "{unit}");
    }
    let names = "import {a as b, c as d} from './x.js'; export {b as e, d as f}; let as = [1]\nas[0] = as / 2 / as[as[as[as[0]]]]\n";
    let r = analyze(names, &Limits::default());
    assert!(r.parsed && r.limitations.is_empty(), "{:?}", r.limitations);
}
