//! BrowserGuard's deterministic analysis engine.
//!
//! The engine has no access to browser APIs, the network, the file system or a clock.
//! It reads bounded inputs and returns evidence. It never runs analysed code.

pub mod api;
pub mod evidence;
pub mod json;
pub mod limits;
pub mod patterns;
pub mod text;

/// Version of the rule set and result schema.
pub const RULESET_VERSION: &str = "1.0.0";
