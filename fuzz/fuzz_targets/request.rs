#![no_main]
libfuzzer_sys::fuzz_target!(|text: &str| {
    let _ = bg_engine::api::handle(text);
    let _ = bg_engine::policy::Policy::parse(text);
});
