#![no_main]
use bg_engine::limits::Limits;
libfuzzer_sys::fuzz_target!(|source: &str| {
    let limits = Limits::default();
    let report = bg_engine::js::analyze(source, &limits);
    assert!(report.references.len() <= limits.max_references_per_file);
    assert!(report.references.iter().all(|r| r.line >= 1 && r.column >= 1));
});
