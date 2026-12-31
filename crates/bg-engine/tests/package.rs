#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::needless_range_loop)]
mod common;
use bg_engine::limits::Limits;
use bg_engine::package::{EntryStatus, PackageReport, PackageSession, SessionOptions, Skip};
use common::{ZipBuilder, zip};

const MANIFEST: &[u8] =
    br#"{"manifest_version":3,"name":"Demo","version":"1.0","permissions":["tabs"],"background":{"service_worker":"bg.js"}}"#;

fn analyze(bytes: Vec<u8>, options: SessionOptions) -> PackageReport {
    let mut s = PackageSession::open(bytes, options).unwrap();
    while !s.step().done {}
    s.finish()
}
fn default(bytes: Vec<u8>) -> PackageReport {
    analyze(bytes, SessionOptions::default())
}
fn codes(r: &PackageReport) -> Vec<&str> {
    r.limitations.iter().map(|l| l.code.as_str()).collect()
}

#[test]
fn analyzes_a_normal_package() {
    let r = default(zip(&[
        ("manifest.json", MANIFEST),
        ("bg.js", b"eval(x)"),
        ("a.html", b"<script src='https://cdn.example/x.js?k=S'></script>"),
        ("i.png", b"\x89PNG\r\n\x1a\n"),
    ]));
    assert!(r.complete, "{:?}", r.limitations);
    assert_eq!(r.manifest.as_ref().unwrap().name.as_deref(), Some("Demo"));
    assert_eq!(r.scripts[0].file, "bg.js");
    assert_eq!(r.sha256.len(), 64);
    assert_eq!(r.entries[1].sha256.as_deref().unwrap().len(), 64);
    assert_eq!(r.html[0].remote_scripts, ["https://cdn.example"]);
    assert!(!serde_json::to_string(&r).unwrap().contains("k=S"));
}

#[test]
fn known_sha256_vector() {
    let r = default(zip(&[("manifest.json", MANIFEST), ("abc.txt", b"abc")]));
    assert_eq!(r.entries[1].sha256.as_deref(), Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

#[test]
fn hostile_entries_are_listed_but_never_read() {
    let z = ZipBuilder::new()
        .stored("manifest.json", MANIFEST)
        .stored("../evil.js", b"eval(1)")
        .symlink("link.js", b"/etc/passwd")
        .encrypted("enc.js", b"eval(1)")
        .stored("bg.js", b"1")
        .build();
    let r = default(z);
    for i in 1..4 {
        assert_eq!(r.entries[i].status, EntryStatus::Refused, "{}", r.entries[i].name);
        assert!(r.entries[i].sha256.is_none());
    }
    assert!(!r.complete);
    assert!(codes(&r).contains(&"entries_refused"));
}

#[test]
fn an_ambiguous_manifest_is_not_chosen() {
    let r = default(zip(&[("manifest.json", MANIFEST), ("manifest.json", b"{}")]));
    assert!(r.manifest.is_none());
    assert!(codes(&r).contains(&"manifest_ambiguous"));
}

#[test]
fn a_missing_or_broken_manifest_is_stated() {
    assert!(codes(&default(zip(&[("a.js", b"1")]))).contains(&"manifest_missing"));
    assert!(codes(&default(zip(&[("manifest.json", b"{")]))).contains(&"manifest_unreadable"));
}

#[test]
fn finds_a_manifest_in_a_single_top_folder() {
    let r = default(zip(&[("ext/manifest.json", MANIFEST), ("ext/bg.js", b"1")]));
    assert_eq!(r.manifest_path.as_deref(), Some("ext/manifest.json"));
    assert!(r.missing_references.is_empty());
}

#[test]
fn missing_referenced_files_are_listed() {
    assert_eq!(default(zip(&[("manifest.json", MANIFEST)])).missing_references, ["bg.js"]);
}

#[test]
fn stopping_early_returns_honest_partial_results() {
    let z = zip(&[("manifest.json", MANIFEST), ("bg.js", b"eval(1)"), ("b.js", b"eval(1)")]);
    let mut s = PackageSession::open(z, SessionOptions::default()).unwrap();
    s.step();
    let r = s.finish();
    assert!(r.manifest.is_some() && !r.complete);
    assert_eq!(r.entries.iter().filter(|e| e.status == EntryStatus::NotReached).count(), 2);
    assert!(codes(&r).contains(&"analysis_incomplete"));
}

#[test]
fn the_total_inflate_budget_is_enforced() {
    let l = Limits { max_total_inflated_bytes: 1500, ..Limits::default() };
    let r = analyze(
        zip(&[("manifest.json", MANIFEST), ("a.txt", &[1; 1000]), ("b.txt", &[2; 1000])]),
        SessionOptions { limits: l, ..Default::default() },
    );
    assert_eq!(r.entries[2].status, EntryStatus::OverLimit);
    assert!(!r.complete && codes(&r).contains(&"inflate_limit"));
}

#[test]
fn oversized_sources_are_hashed_but_not_parsed() {
    let l = Limits { max_source_bytes: 10, ..Limits::default() };
    let r =
        analyze(zip(&[("manifest.json", MANIFEST), ("bg.js", b"eval(1);eval(2);")]), SessionOptions { limits: l, ..Default::default() });
    assert!(r.entries[1].sha256.is_some() && r.scripts.is_empty() && !r.complete);
}

#[test]
fn skipped_entries_carry_their_reason() {
    let z = zip(&[("manifest.json", MANIFEST), ("bg.js", b"eval(1)")]);
    let r = analyze(z, SessionOptions { skip: vec![Skip { index: 1, reason: "engine_trap".into() }], ..Default::default() });
    assert_eq!(r.entries[1].status, EntryStatus::Skipped);
    assert!(codes(&r).contains(&"engine_trap") && !r.complete);
}

#[test]
fn nested_archives_and_wasm_are_noted_not_opened() {
    let r = default(zip(&[("manifest.json", MANIFEST), ("bg.js", b""), ("x.zip", b"PK\x03\x04"), ("m.bin", b"\0asm\x01\0\0\0")]));
    assert_eq!(r.entries[2].file_type, "archive");
    assert_eq!(r.entries[3].file_type, "webassembly");
    assert!(codes(&r).contains(&"nested_archive"));
}

#[test]
fn reads_crx3_and_says_the_signature_was_not_checked() {
    let mut crx = b"Cr24\x03\0\0\0\x04\0\0\0abcd".to_vec();
    crx.extend(zip(&[("manifest.json", MANIFEST), ("bg.js", b"")]));
    let r = default(crx);
    assert_eq!(r.format, "crx3");
    assert!(codes(&r).contains(&"signature_not_verified"));
}

#[test]
fn rejects_other_containers() {
    let open = |b: &[u8]| PackageSession::open(b.to_vec(), SessionOptions::default()).err().unwrap().code;
    assert_eq!(open(b"Cr24\x02\0\0\0\x04\0\0\0abcd"), "crx_version_unsupported");
    assert_eq!(open(b"Cr24\x03\0\0\0\xff\xff\xff\xffabcd"), "archive_damaged");
    assert_eq!(open(b"Rar!\x1a\x07\0"), "not_an_archive");
    assert_eq!(open(b"{}"), "not_an_archive");
}
