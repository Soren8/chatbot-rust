#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

#[derive(Debug, Default)]
pub struct SseFramer {
    bytes: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
}
impl SseFramer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.bytes.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(pos) = self.bytes.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = self.bytes.drain(..=pos).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.line(String::from_utf8_lossy(&line).into_owned(), &mut out);
        }
        out
    }
    fn line(&mut self, line: String, out: &mut Vec<SseEvent>) {
        if line.is_empty() {
            self.dispatch(out);
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, value) = line.split_once(':').unwrap_or((&line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.event = Some(value.to_owned()),
            "data" => self.data.push(value.to_owned()),
            _ => {}
        }
    }
    fn dispatch(&mut self, out: &mut Vec<SseEvent>) {
        if !self.data.is_empty() {
            out.push(SseEvent {
                event: self.event.take(),
                data: self.data.join("\n"),
            });
        } else {
            self.event = None;
        }
        self.data.clear();
    }
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        if !self.bytes.is_empty() {
            let line = String::from_utf8_lossy(&self.bytes).into_owned();
            self.bytes.clear();
            self.line(line, &mut out);
        }
        self.dispatch(&mut out);
        out
    }
}
