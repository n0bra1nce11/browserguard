#![no_main]
use bg_engine::limits::Limits;
libfuzzer_sys::fuzz_target!(|text: &str| {
    if let Ok(report) = bg_engine::package::PackageReport::from_manifest("manifest.json", text, &Limits::default()) {
        let _ = serde_json::to_string(&bg_engine::api::package_result(report)).expect("a report is always valid JSON");
    }
});
