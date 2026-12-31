//! Typed request dispatcher. Unknown operations and unknown fields are rejected.
use serde::Deserialize;
use serde_json::{Value, json};

use crate::RULESET_VERSION;
use crate::evidence::EngineError;
use crate::limits::Limits;

/// Largest request accepted by [`handle`].
pub const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(
    tag = "op",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Request {
    Info {},
}

/// Handles one JSON request.
pub fn handle(request: &str) -> Result<Value, EngineError> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(EngineError::new(
            "request_too_large",
            "The request is larger than the engine accepts.",
        ));
    }
    let request: Request = serde_json::from_str(request).map_err(|e| {
        EngineError::new(
            "request_invalid",
            format!(
                "The request was rejected: {}",
                crate::text::label(&e.to_string())
            ),
        )
    })?;
    match request {
        Request::Info {} => {
            Ok(json!({ "rulesetVersion": RULESET_VERSION, "limits": Limits::default() }))
        }
    }
}
