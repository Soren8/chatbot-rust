use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct ToolOutcome {
    pub model: String,
    pub success: bool,
    pub item: Value,
}

impl ToolOutcome {
    pub fn new(model: impl Into<String>, success: bool) -> Self {
        let model = model.into();
        Self {
            item: json!({"content": model, "success": success}),
            model,
            success,
        }
    }
}

pub mod exec;
pub mod files;
pub mod patch;
