//! Codex-compatible `apply_patch` parser and applier (tools.md §5).
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hunk {
    AddFile {
        path: String,
        contents: String,
    },
    DeleteFile {
        path: String,
    },
    UpdateFile {
        path: String,
        move_path: Option<String>,
        chunks: Vec<UpdateChunk>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateChunk {
    pub change_context: Option<String>,
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
    pub is_end_of_file: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("patch line {line}: {message}")]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileChangeKind {
    Add {
        content: String,
    },
    Delete {
        old: String,
    },
    Update {
        move_path: Option<PathBuf>,
        old: String,
        new: String,
    },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    pub path: PathBuf,
    pub kind: FileChangeKind,
    pub unified_diff: String,
}

#[derive(Debug, Error)]
pub enum ApplyError {
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error("path is outside root: {0}")]
    PathEscape(String),
    #[error("{path}: {message}")]
    Io { path: PathBuf, message: String },
    #[error("{path}: could not locate patch context")]
    ContextNotFound { path: PathBuf },
    #[error("{path}: file already exists")]
    AlreadyExists { path: PathBuf },
    #[error("{path}: file does not exist")]
    NotFound { path: PathBuf },
}
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
    #[error("No files were modified.")]
    NoFilesModified,
}

fn parse_lines(text: &str) -> Vec<&str> {
    text.split_terminator('\n')
        .map(|s| s.strip_suffix('\r').unwrap_or(s))
        .collect()
}
fn perr(line: usize, message: impl Into<String>) -> ParseError {
    ParseError {
        line,
        message: message.into(),
    }
}

pub fn parse_patch(text: &str) -> Result<Vec<Hunk>, ParseError> {
    let lines = parse_lines(text);
    if lines.first().map(|line| line.trim()) != Some("*** Begin Patch") {
        return Err(perr(1, "expected *** Begin Patch"));
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < lines.len() && lines[i].trim() != "*** End Patch" {
        let line = lines[i];
        if let Some(path) = line.strip_prefix("*** Add File: ") {
            i += 1;
            let mut content = Vec::new();
            while i < lines.len() && lines[i].starts_with('+') {
                content.push(lines[i][1..].to_owned());
                i += 1;
            }
            if content.is_empty() {
                return Err(perr(i, "add hunk requires at least one + line"));
            }
            out.push(Hunk::AddFile {
                path: path.to_owned(),
                contents: format!("{}\n", content.join("\n")),
            });
        } else if let Some(path) = line.strip_prefix("*** Delete File: ") {
            out.push(Hunk::DeleteFile {
                path: path.to_owned(),
            });
            i += 1;
        } else if let Some(path) = line.strip_prefix("*** Update File: ") {
            i += 1;
            let mut move_path = None;
            if i < lines.len() {
                if let Some(p) = lines[i].strip_prefix("*** Move to: ") {
                    move_path = Some(p.to_owned());
                    i += 1;
                }
            }
            let mut chunks = Vec::new();
            let mut pending_context = None;
            while i < lines.len()
                && (!lines[i].starts_with("*** ") || lines[i] == "*** End of File")
            {
                if lines[i] == "@@" || lines[i].starts_with("@@ ") {
                    pending_context =
                        Some(lines[i].strip_prefix("@@").unwrap().trim_start().to_owned());
                    i += 1;
                }
                let mut old_lines = Vec::new();
                let mut new_lines = Vec::new();
                let mut eof = false;
                let mut saw = false;
                while i < lines.len()
                    && (!lines[i].starts_with("*** ") || lines[i] == "*** End of File")
                    && lines[i] != "@@"
                    && !lines[i].starts_with("@@ ")
                {
                    let l = lines[i];
                    if l == "*** End of File" {
                        eof = true;
                        i += 1;
                        break;
                    }
                    if l.is_empty() {
                        old_lines.push(String::new());
                        new_lines.push(String::new());
                    } else if let Some(v) = l.strip_prefix(' ') {
                        old_lines.push(v.to_owned());
                        new_lines.push(v.to_owned());
                    } else if let Some(v) = l.strip_prefix('-') {
                        old_lines.push(v.to_owned());
                    } else if let Some(v) = l.strip_prefix('+') {
                        new_lines.push(v.to_owned());
                    } else {
                        return Err(perr(i + 1, "invalid update line"));
                    }
                    saw = true;
                    i += 1;
                }
                if !saw && !eof {
                    return Err(perr(i + 1, "expected update chunk"));
                }
                chunks.push(UpdateChunk {
                    change_context: pending_context.take(),
                    old_lines,
                    new_lines,
                    is_end_of_file: eof,
                });
            }
            if chunks.is_empty() && move_path.is_none() {
                return Err(perr(i + 1, "update hunk requires a change"));
            }
            out.push(Hunk::UpdateFile {
                path: path.to_owned(),
                move_path,
                chunks,
            });
        } else {
            return Err(perr(i + 1, "invalid hunk header"));
        }
    }
    if i >= lines.len() {
        return Err(perr(lines.len() + 1, "missing *** End Patch"));
    }
    if i + 1 < lines.len() {
        return Err(perr(i + 2, "unexpected content after *** End Patch"));
    }
    Ok(out)
}

pub fn parse_patch_lenient(text: &str) -> Result<Vec<Hunk>, ParseError> {
    let mut s = text.trim().to_owned();
    let first_line_end = s.find('\n').unwrap_or(s.len());
    let opener = s[..first_line_end].trim();
    let marker = opener
        .strip_prefix("apply_patch ")
        .unwrap_or(opener)
        .strip_prefix("<<");
    if let (Some(marker), true) = (marker, first_line_end < s.len()) {
        let marker = marker.trim();
        let delimiter = if marker.len() >= 2
            && ((marker.starts_with('\'') && marker.ends_with('\''))
                || (marker.starts_with('"') && marker.ends_with('"')))
        {
            &marker[1..marker.len() - 1]
        } else if !marker.starts_with('\'') && !marker.starts_with('"') {
            marker
        } else {
            ""
        };
        if !delimiter.is_empty() {
            let body = &s[first_line_end + 1..];
            let endmark = format!("\n{delimiter}");
            s = body
                .strip_suffix(&endmark)
                .unwrap_or(body)
                .trim_end_matches('\n')
                .to_owned();
        }
    }
    if !s.starts_with("*** Begin Patch") {
        return Err(perr(1, "expected *** Begin Patch"));
    }
    parse_patch(&s)
}

fn normalize(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{2018}'..='\u{201b}' => '\'',
            '\u{201c}'..='\u{201f}' => '"',
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            '\u{00a0}' | '\u{2002}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => ' ',
            c => c,
        })
        .collect()
}
pub fn seek_sequence(
    lines: &[String],
    pattern: &[String],
    start: usize,
    eof: bool,
) -> Option<usize> {
    if pattern.is_empty() {
        return Some(start);
    }
    if pattern.len() > lines.len() || start > lines.len() {
        return None;
    }
    let max_start = lines.len() - pattern.len();
    let candidates: Vec<usize> = if eof {
        let anchored_start = start.max(max_start);
        (anchored_start..=max_start).collect()
    } else if start <= max_start {
        (start..=max_start).collect()
    } else {
        Vec::new()
    };
    for pass in 0..4 {
        for &i in &candidates {
            if pattern.iter().enumerate().all(|(j, p)| {
                let l = &lines[i + j];
                match pass {
                    0 => l == p,
                    1 => l.trim_end() == p.trim_end(),
                    2 => l.trim() == p.trim(),
                    _ => normalize(l).trim() == normalize(p).trim(),
                }
            }) {
                return Some(i);
            }
        }
    }
    None
}

fn safe_path(root: &Path, input: &str) -> Result<PathBuf, ApplyError> {
    let p = Path::new(input);
    let result = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };
    let root_abs = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let resolved = if result.is_absolute() {
        result.clone()
    } else {
        std::env::current_dir().unwrap_or_default().join(&result)
    };
    let normalized = lexical_normalize(&resolved);
    let nr = lexical_normalize(&root_abs);
    if !normalized.starts_with(&nr) {
        return Err(ApplyError::PathEscape(input.to_owned()));
    }
    let mut ancestor = normalized.as_path();
    while !ancestor.exists() {
        ancestor = ancestor
            .parent()
            .ok_or_else(|| ApplyError::PathEscape(input.to_owned()))?;
    }
    let canonical_ancestor = fs::canonicalize(ancestor).map_err(|e| ApplyError::Io {
        path: ancestor.to_path_buf(),
        message: e.to_string(),
    })?;
    if !canonical_ancestor.starts_with(&nr) {
        return Err(ApplyError::PathEscape(input.to_owned()));
    }
    Ok(normalized)
}
fn lexical_normalize(p: &Path) -> PathBuf {
    let mut r = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                r.pop();
            }
            _ => r.push(c.as_os_str()),
        }
    }
    r
}
fn split_content(s: &str) -> (Vec<String>, bool, &'static str) {
    let ending = if s.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing = s.ends_with('\n');
    let mut lines: Vec<String> = if s.is_empty() {
        Vec::new()
    } else {
        s.split('\n')
            .map(|x| x.strip_suffix('\r').unwrap_or(x).to_owned())
            .collect()
    };
    if trailing {
        lines.pop();
    }
    (lines, trailing, ending)
}
fn join_content(lines: &[String], trailing: bool, ending: &str) -> String {
    let mut s = lines.join(ending);
    if trailing && !lines.is_empty() {
        s.push_str(ending);
    }
    s
}

pub fn compute_changes(root: &Path, hunks: &[Hunk]) -> Result<Vec<FileChange>, ApplyError> {
    let mut changes = Vec::new();
    let mut overlay: HashMap<PathBuf, Option<String>> = HashMap::new();
    for h in hunks {
        match h {
            Hunk::AddFile { path, contents } => {
                let p = safe_path(root, path)?;
                if overlay.get(&p).and_then(|v| v.as_ref()).is_some()
                    || (overlay.get(&p).is_none() && p.exists())
                {
                    return Err(ApplyError::AlreadyExists { path: p });
                }
                overlay.insert(p.clone(), Some(contents.clone()));
                changes.push(FileChange {
                    path: p,
                    kind: FileChangeKind::Add {
                        content: contents.clone(),
                    },
                    unified_diff: diff_with_headers(
                        "/dev/null",
                        &format!("b/{path}"),
                        "",
                        contents,
                    ),
                });
            }
            Hunk::DeleteFile { path } => {
                let p = safe_path(root, path)?;
                let old = match overlay.get(&p) {
                    Some(Some(content)) => content.clone(),
                    Some(None) => return Err(ApplyError::NotFound { path: p.clone() }),
                    None => fs::read_to_string(&p).map_err(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            ApplyError::NotFound { path: p.clone() }
                        } else {
                            ApplyError::Io {
                                path: p.clone(),
                                message: e.to_string(),
                            }
                        }
                    })?,
                };
                overlay.insert(p.clone(), None);
                changes.push(FileChange {
                    path: p,
                    kind: FileChangeKind::Delete { old: old.clone() },
                    unified_diff: diff_with_headers(&format!("a/{path}"), "/dev/null", &old, ""),
                });
            }
            Hunk::UpdateFile {
                path,
                move_path,
                chunks,
            } => {
                let p = safe_path(root, path)?;
                let old = match overlay.get(&p) {
                    Some(Some(content)) => content.clone(),
                    Some(None) => return Err(ApplyError::NotFound { path: p.clone() }),
                    None => fs::read_to_string(&p).map_err(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            ApplyError::NotFound { path: p.clone() }
                        } else {
                            ApplyError::Io {
                                path: p.clone(),
                                message: e.to_string(),
                            }
                        }
                    })?,
                };
                let (mut lines, trailing, ending) = split_content(&old);
                let mut cursor = 0;
                for c in chunks {
                    if let Some(ctx) = &c.change_context {
                        if !ctx.is_empty() {
                            let ix = seek_sequence(&lines, &[ctx.clone()], cursor, false)
                                .ok_or_else(|| ApplyError::ContextNotFound { path: p.clone() })?;
                            cursor = ix + 1;
                        }
                    }
                    let ix = if c.old_lines.is_empty() {
                        lines
                            .len()
                            .saturating_sub(usize::from(lines.last().is_some_and(String::is_empty)))
                    } else {
                        seek_sequence(&lines, &c.old_lines, cursor, c.is_end_of_file)
                            .ok_or_else(|| ApplyError::ContextNotFound { path: p.clone() })?
                    };
                    lines.splice(ix..ix + c.old_lines.len(), c.new_lines.clone());
                    cursor = ix + c.new_lines.len();
                }
                let new = join_content(&lines, trailing, &ending);
                let dest = move_path.as_ref().map(|x| safe_path(root, x)).transpose()?;
                if let Some(dest_path) = &dest {
                    if dest_path != &p {
                        overlay.insert(p.clone(), None);
                    }
                    overlay.insert(dest_path.clone(), Some(new.clone()));
                } else {
                    overlay.insert(p.clone(), Some(new.clone()));
                }
                changes.push(FileChange {
                    path: p,
                    kind: FileChangeKind::Update {
                        move_path: dest,
                        old: old.clone(),
                        new: new.clone(),
                    },
                    unified_diff: diff(path, &old, &new),
                });
            }
        }
    }
    Ok(changes)
}

fn diff(path: &str, old: &str, new: &str) -> String {
    diff_with_headers(&format!("a/{path}"), &format!("b/{path}"), old, new)
}
fn diff_with_headers(old_header: &str, new_header: &str, old: &str, new: &str) -> String {
    let mut out = similar::TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(old_header, new_header)
        .to_string();
    if out.is_empty() {
        out = format!("--- {old_header}\n+++ {new_header}\n");
    }
    out
}

pub fn apply_changes(_root: &Path, changes: &[FileChange]) -> Result<(), ApplyError> {
    let mut staged = Vec::new();
    let staging_result = (|| {
        for (idx, c) in changes.iter().enumerate() {
            let (dest, content) = match &c.kind {
                FileChangeKind::Add { content } => (c.path.clone(), Some(content.as_str())),
                FileChangeKind::Update { move_path, new, .. } => (
                    move_path.clone().unwrap_or_else(|| c.path.clone()),
                    Some(new.as_str()),
                ),
                FileChangeKind::Delete { .. } => (c.path.clone(), None),
            };
            if let Some(content) = content {
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| ApplyError::Io {
                        path: parent.to_path_buf(),
                        message: e.to_string(),
                    })?;
                }
                let name = dest.file_name().unwrap_or_default().to_string_lossy();
                let temp = dest
                    .with_file_name(format!(".{name}.apply-patch-{}-{idx}", std::process::id()));
                let mut f = fs::File::create(&temp).map_err(|e| ApplyError::Io {
                    path: temp.clone(),
                    message: e.to_string(),
                })?;
                staged.push((temp.clone(), dest));
                f.write_all(content.as_bytes())
                    .map_err(|e| ApplyError::Io {
                        path: temp,
                        message: e.to_string(),
                    })?;
            }
        }
        Ok(())
    })();
    if let Err(error) = staging_result {
        for (temp, _) in &staged {
            let _ = fs::remove_file(temp);
        }
        return Err(error);
    }
    for (temp, dest) in &staged {
        fs::rename(temp, dest).map_err(|e| ApplyError::Io {
            path: dest.clone(),
            message: e.to_string(),
        })?;
    }
    for c in changes {
        match &c.kind {
            FileChangeKind::Delete { .. } => {
                fs::remove_file(&c.path).map_err(|e| ApplyError::Io {
                    path: c.path.clone(),
                    message: e.to_string(),
                })?;
            }
            FileChangeKind::Update {
                move_path: Some(to),
                ..
            } if to != &c.path => {
                fs::remove_file(&c.path).map_err(|e| ApplyError::Io {
                    path: c.path.clone(),
                    message: e.to_string(),
                })?;
            }
            _ => {}
        }
    }
    Ok(())
}
pub fn apply_patch(root: &Path, text: &str) -> Result<Vec<FileChange>, Error> {
    let h = parse_patch_lenient(text)?;
    if h.is_empty() {
        return Err(Error::NoFilesModified);
    }
    let changes = compute_changes(root, &h)?;
    apply_changes(root, &changes)?;
    Ok(changes)
}
