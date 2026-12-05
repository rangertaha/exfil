//! The typed shape of a tool failure.
//!
//! Every `isError` result carries one [`ToolError`] as
//! `structuredContent.error`, with the same JSON in its text block, so an agent
//! can branch on `kind` and fix the named `field` without parsing prose.

use serde::Serialize;
use serde_json::{json, Value};

/// What went wrong, as a stable machine-readable word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// An argument was missing, unknown, of the wrong type, or out of range.
    InvalidArgument,
    /// The named record does not exist.
    NotFound,
    /// Data or a model the tool needs is missing; `hint` names the fix.
    NotReady,
    /// A remote system could not be reached.
    Network,
    /// Anything else.
    Failed,
}

/// One tool failure.
///
/// It deliberately does not implement `std::error::Error`: if it did, the
/// `From<anyhow::Error>` impl below would overlap anyhow's own blanket impl.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolError {
    /// What went wrong.
    pub kind: ErrorKind,
    /// A sentence for the agent and its user.
    pub message: String,
    /// The argument at fault, for `invalid_argument`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The call that fixes it, where exfil knows one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl ToolError {
    /// An error of `kind` with no field or hint.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        ToolError {
            kind,
            message: message.into(),
            field: None,
            hint: None,
        }
    }

    /// A bad argument, naming the field at fault.
    pub fn invalid(field: &str, message: impl Into<String>) -> Self {
        ToolError {
            field: Some(field.to_string()),
            ..Self::new(ErrorKind::InvalidArgument, message)
        }
    }

    /// Attach the call that fixes this error.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// The MCP `tools/call` result for this error. The protocol layer adds
    /// `resultType`.
    pub fn to_result(&self) -> Value {
        let body = json!({ "error": self });
        json!({
            "isError": true,
            "content": [{ "type": "text", "text": body.to_string() }],
            "structuredContent": body,
        })
    }
}

impl From<anyhow::Error> for ToolError {
    fn from(e: anyhow::Error) -> Self {
        Self::new(ErrorKind::Failed, format!("{e:#}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anyhow_maps_to_failed_and_optional_fields_are_omitted() {
        let e = ToolError::from(anyhow::anyhow!("x"));
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            json!({"kind": "failed", "message": "x"})
        );
        let e = ToolError::invalid("target", "required").with_hint("h");
        assert_eq!(
            serde_json::to_value(&e).unwrap(),
            json!({"kind": "invalid_argument", "message": "required", "field": "target", "hint": "h"})
        );
    }
}
