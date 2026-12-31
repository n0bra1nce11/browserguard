//! JSON-in, JSON-out facade. It has no browser capability of its own.
use serde_json::json;
use wasm_bindgen::prelude::wasm_bindgen;

/// Runs one bounded engine request and returns `{"ok": …}` or `{"error": {code, message}}`.
#[wasm_bindgen]
#[must_use]
pub fn call(request: &str) -> String {
    reply(bg_engine::api::handle(request))
}

fn reply<T: serde::Serialize>(result: Result<T, bg_engine::evidence::EngineError>) -> String {
    match result {
        Ok(value) => json!({ "ok": value }).to_string(),
        Err(error) => json!({ "error": error }).to_string(),
    }
}

/// One package analysis. The caller drives it step by step and can stop between steps.
#[wasm_bindgen]
pub struct PackageSession {
    pending: Option<(Vec<u8>, String)>,
    session: Option<bg_engine::package::PackageSession>,
}

#[wasm_bindgen]
impl PackageSession {
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new(bytes: Vec<u8>, options: String) -> Self {
        Self { pending: Some((bytes, options)), session: None }
    }

    /// Reads the archive directory.
    pub fn open(&mut self) -> String {
        let closed = || bg_engine::evidence::EngineError::new("session_closed", "The session is closed.");
        reply((|| {
            let (bytes, options) = self.pending.take().ok_or_else(closed)?;
            let options = serde_json::from_str(&options)
                .map_err(|_| bg_engine::evidence::EngineError::new("request_invalid", "The analysis options were rejected."))?;
            let session = bg_engine::package::PackageSession::open(bytes, options)?;
            let progress = session.progress();
            self.session = Some(session);
            Ok(progress)
        })())
    }

    /// Reads one file from the package.
    pub fn step(&mut self) -> String {
        reply(
            self.session
                .as_mut()
                .map(bg_engine::package::PackageSession::step)
                .ok_or_else(|| bg_engine::evidence::EngineError::new("session_closed", "The session is closed.")),
        )
    }

    /// Returns the report and findings, and closes the session.
    pub fn finish(&mut self) -> String {
        reply(
            self.session
                .take()
                .map(|s| bg_engine::api::package_result(s.finish()))
                .ok_or_else(|| bg_engine::evidence::EngineError::new("session_closed", "The session is closed.")),
        )
    }
}
