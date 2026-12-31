//! JSON-in, JSON-out facade. It has no browser capability of its own.
use serde_json::json;
use wasm_bindgen::prelude::wasm_bindgen;

/// Runs one bounded engine request and returns `{"ok": …}` or `{"error": {code, message}}`.
#[wasm_bindgen]
#[must_use]
pub fn call(request: &str) -> String {
    match bg_engine::api::handle(request) {
        Ok(value) => json!({ "ok": value }).to_string(),
        Err(error) => json!({ "error": error }).to_string(),
    }
}
