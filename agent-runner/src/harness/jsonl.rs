use serde_json::Value;
use thiserror::Error;

pub const MAX_JSONL_LINE: usize = 8 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum JsonlError {
    #[error("JSONL line exceeded {MAX_JSONL_LINE} bytes")]
    LineTooLong,
    #[error("malformed JSONL line: {sample}")]
    Malformed { sample: String },
}

#[derive(Debug, Default)]
pub struct JsonlDecoder {
    buffer: Vec<u8>,
    discarding: bool,
}

impl JsonlDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<Result<Value, JsonlError>> {
        let mut lines = Vec::new();
        for &byte in bytes {
            if byte == b'\n' {
                if self.discarding {
                    lines.push(Err(JsonlError::LineTooLong));
                    self.discarding = false;
                    self.buffer.clear();
                    continue;
                }
                if self.buffer.last() == Some(&b'\r') {
                    self.buffer.pop();
                }
                if !self.buffer.is_empty() {
                    lines.push(self.decode_buffer());
                }
                self.buffer.clear();
            } else if !self.discarding {
                if self.buffer.len() == MAX_JSONL_LINE {
                    self.buffer.clear();
                    self.discarding = true;
                } else {
                    self.buffer.push(byte);
                }
            }
        }
        lines
    }

    pub fn finish(&mut self) -> Option<Result<Value, JsonlError>> {
        if self.discarding {
            self.discarding = false;
            self.buffer.clear();
            return Some(Err(JsonlError::LineTooLong));
        }
        if self.buffer.is_empty() {
            return None;
        }
        if self.buffer.last() == Some(&b'\r') {
            self.buffer.pop();
        }
        if self.buffer.is_empty() {
            return None;
        }
        Some(self.decode_buffer())
    }

    fn decode_buffer(&self) -> Result<Value, JsonlError> {
        serde_json::from_slice(&self.buffer).map_err(|_| {
            let sample =
                String::from_utf8_lossy(&self.buffer[..self.buffer.len().min(200)]).into_owned();
            JsonlError::Malformed { sample }
        })
    }
}
