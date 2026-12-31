//! Bounded JSON reading that reports ambiguity instead of hiding it.
use std::cell::RefCell;
use std::fmt;

use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::evidence::EngineError;
use crate::limits::Limits;
use crate::text::label;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonIssue {
    DuplicateKey(String),
    CommentsPresent,
}

#[derive(Debug)]
pub struct Document {
    pub value: Value,
    pub issues: Vec<JsonIssue>,
}

const DEPTH_MARK: &str = "bg-depth-exceeded";
const MAX_ISSUES: usize = 50;

struct Seed<'a> {
    depth: usize,
    max: usize,
    issues: &'a RefCell<Vec<JsonIssue>>,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl Seed<'_> {
    fn child<E: Error>(&self) -> Result<Seed<'_>, E> {
        if self.depth >= self.max {
            return Err(E::custom(DEPTH_MARK));
        }
        Ok(Seed {
            depth: self.depth + 1,
            max: self.max,
            issues: self.issues,
        })
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        self.child::<A::Error>()?;
        while let Some(v) = seq.next_element_seed(self.child()?)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        self.child::<A::Error>()?;
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(self.child()?)?;
            if out.contains_key(&key) {
                let mut issues = self.issues.borrow_mut();
                if issues.len() < MAX_ISSUES {
                    issues.push(JsonIssue::DuplicateKey(label(&key)));
                }
            }
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

/// Replaces comments with spaces outside string literals. Browsers accept `//`
/// comments in manifests.
fn strip_comments(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let (mut in_string, mut escaped, mut found) = (false, false, false);
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_string = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                found = true;
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                found = true;
                chars.next();
                let mut previous = ' ';
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                    }
                    if previous == '*' && n == '/' {
                        break;
                    }
                    previous = n;
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    (out, found)
}

/// Parses a JSON document within the size and depth limits.
pub fn parse_document(text: &str, limits: &Limits) -> Result<Document, EngineError> {
    if text.len() > limits.max_manifest_bytes {
        return Err(EngineError::new(
            "json_too_large",
            format!(
                "The document is larger than the {} byte limit.",
                limits.max_manifest_bytes
            ),
        ));
    }
    let (text, commented) = strip_comments(text.strip_prefix('\u{feff}').unwrap_or(text));
    let issues = RefCell::new(Vec::new());
    if commented {
        issues.borrow_mut().push(JsonIssue::CommentsPresent);
    }
    let mut de = serde_json::Deserializer::from_str(&text);
    let seed = Seed {
        depth: 0,
        max: limits.max_json_depth,
        issues: &issues,
    };
    let value = seed
        .deserialize(&mut de)
        .and_then(|v| de.end().map(|()| v))
        .map_err(|e| {
            let message = e.to_string();
            if message.contains(DEPTH_MARK) || message.contains("recursion limit") {
                EngineError::new(
                    "json_too_deep",
                    format!("Nesting is deeper than {} levels.", limits.max_json_depth),
                )
            } else {
                EngineError::new(
                    "json_invalid",
                    format!(
                        "Not valid JSON at line {}, column {}.",
                        e.line(),
                        e.column()
                    ),
                )
            }
        })?;
    Ok(Document {
        value,
        issues: issues.into_inner(),
    })
}
