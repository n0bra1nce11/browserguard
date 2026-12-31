#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::needless_range_loop)]
mod common;
use bg_engine::limits::Limits;
use bg_engine::zip::{Archive, EntryIssue};
use common::{ZipBuilder, zip};

fn open(b: &[u8]) -> Result<Archive<'_>, bg_engine::evidence::EngineError> {
    Archive::open(b, &Limits::default())
}

#[test]
fn reads_stored_and_deflated_entries() {
    let z = ZipBuilder::new().stored("a.txt", b"hello").deflated("b.txt", &[b'x'; 500]).build();
    let a = open(&z).unwrap();
    assert_eq!(a.entries().len(), 2);
    assert_eq!(a.read(0, 100).unwrap(), b"hello");
    assert_eq!(a.read(1, 500).unwrap(), vec![b'x'; 500]);
}

#[test]
fn flags_unsafe_names() {
    let z = zip(&[("../../etc/passwd", b"x"), ("/abs", b"x"), ("C:/w", b"x"), ("a\\..\\b", b"x"), ("ok/a..b.js", b"x"), ("a/./b", b"x")]);
    let a = open(&z).unwrap();
    let has = |i: usize, k: EntryIssue| a.entries()[i].issues.contains(&k);
    assert!(has(0, EntryIssue::PathTraversal));
    assert!(has(1, EntryIssue::AbsolutePath));
    assert!(has(2, EntryIssue::AbsolutePath));
    assert!(has(3, EntryIssue::PathTraversal) && has(3, EntryIssue::Backslash));
    assert!(a.entries()[4].issues.is_empty());
    assert!(!a.entries()[0].readable() && a.entries()[4].readable());
}

#[test]
fn flags_duplicates_including_case_and_order() {
    let z = zip(&[("manifest.json", b"1"), ("manifest.json", b"2"), ("Manifest.json", b"3")]);
    let a = open(&z).unwrap();
    assert!(a.entries().iter().take(2).all(|e| e.issues.contains(&EntryIssue::DuplicateName)));
    assert!(a.entries()[2].issues.contains(&EntryIssue::CaseCollision));
}

#[test]
fn stops_decompression_bombs_by_ratio_size_and_lying_headers() {
    let z = ZipBuilder::new().deflated("bomb", &vec![0u8; 3_000_000]).build();
    assert!(open(&z).unwrap().entries()[0].issues.contains(&EntryIssue::CompressionRatio));
    let z = ZipBuilder::new().deflated_claiming("liar", &vec![b'a'; 5000], 100).build();
    assert_eq!(open(&z).unwrap().read(0, 1_000_000).unwrap_err().code, "entry_size_mismatch");
    let z = zip(&[("big", &vec![1u8; 5000])]);
    assert_eq!(open(&z).unwrap().read(0, 100).unwrap_err().code, "entry_too_large");
}

#[test]
fn detects_corrupt_content() {
    let mut z = zip(&[("a", b"hello world")]);
    let at = z.windows(5).position(|w| w == b"hello").unwrap();
    z[at] = b'j';
    assert_eq!(open(&z).unwrap().read(0, 100).unwrap_err().code, "entry_checksum_mismatch");
}

#[test]
fn rejects_files_that_are_not_supported_archives() {
    assert_eq!(open(b"").unwrap_err().code, "not_an_archive");
    assert_eq!(open(&[0u8; 5000]).unwrap_err().code, "not_an_archive");
    let z = zip(&[("a", b"hello")]);
    assert!(open(&z[..z.len() - 5]).is_err());
}

#[test]
fn rejects_too_many_entries_before_reading_them() {
    let l = Limits { max_entries: 3, ..Limits::default() };
    let z = zip(&[("a", b""), ("b", b""), ("c", b""), ("d", b"")]);
    assert_eq!(Archive::open(&z, &l).unwrap_err().code, "too_many_entries");
}

#[test]
fn flags_overlapping_and_mismatching_headers() {
    let z = ZipBuilder::new().stored("a", b"hello").alias("b", 0).build();
    let a = open(&z).unwrap();
    assert!(a.entries()[1].issues.contains(&EntryIssue::HeaderMismatch));
    assert!(a.entries()[1].issues.contains(&EntryIssue::Overlap));
}

#[test]
fn every_truncation_is_handled_without_a_panic() {
    let z = ZipBuilder::new().stored("a.txt", b"hello").deflated("b.txt", &[b'x'; 500]).build();
    for n in 0..z.len() {
        if let Ok(a) = open(&z[..n]) {
            for i in 0..a.entries().len() {
                let _ = a.read(i, 1000);
            }
        }
    }
}
