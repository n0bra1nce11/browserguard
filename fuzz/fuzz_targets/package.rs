#![no_main]
use bg_engine::limits::Limits;
use bg_engine::package::{PackageSession, SessionOptions};
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let limits = Limits { max_total_inflated_bytes: 1 << 20, ..Limits::default() };
    let Ok(mut session) = PackageSession::open(data.to_vec(), SessionOptions { limits, ..Default::default() }) else { return };
    while !session.step().done {}
    let report = session.finish();
    assert!(report.inflated_bytes <= limits.max_total_inflated_bytes);
    for entry in &report.entries {
        assert!(entry.issues.is_empty() || entry.sha256.is_none(), "a flagged entry was read");
    }
    let result = bg_engine::api::package_result(report);
    let _: bg_engine::imported::Package = serde_json::from_value(result["report"].clone()).expect("a report can be read back");
});
