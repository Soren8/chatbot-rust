use super::ToolOutcome;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub async fn view_image(input: Value, root: &Path, default_cwd: &Path) -> ToolOutcome {
    const MAX_IMAGE_BYTES: usize = 700 * 1024;
    const MAX_INPUT_BYTES: usize = 20 * 1024 * 1024;

    let parsed = match object_args(&input, &["path", "detail"]) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let Some(path_value) = parsed.get("path").and_then(Value::as_str) else {
        return ToolOutcome::new("path is required and must be a string", false);
    };
    let detail = match parsed.get("detail") {
        None => None,
        Some(Value::String(detail)) if matches!(detail.as_str(), "high" | "original") => {
            Some(detail.clone())
        }
        Some(_) => return ToolOutcome::new("detail must be high or original", false),
    };
    let path = match resolve(path_value, default_cwd, root) {
        Ok(p) => p,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(e) => return ToolOutcome::new(format!("read failed: {e}"), false),
    };
    if bytes.len() > MAX_INPUT_BYTES {
        return ToolOutcome::new(
            format!("image is {} bytes; input limit is 20 MiB", bytes.len()),
            false,
        );
    }
    let mime = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "image/gif"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        "image/webp"
    } else {
        return ToolOutcome::new("not a supported image (png, jpeg, gif, webp)", false);
    };
    let needs_decode = bytes.len() > MAX_IMAGE_BYTES;
    let source_mime = mime.to_owned();
    let source_bytes = bytes.clone();
    let processed = match tokio::task::spawn_blocking(move || {
        let image = image::load_from_memory(&source_bytes).map_err(|error| error.to_string())?;
        let (width, height) = image::GenericImageView::dimensions(&image);
        if width <= 2048 && height <= 2048 && !needs_decode {
            return Ok((source_bytes, None));
        }
        let mut bound = 2048u32;
        loop {
            let resized = image.resize(bound, bound, image::imageops::FilterType::Triangle);
            let mut encoded = std::io::Cursor::new(Vec::new());
            if source_mime == "image/jpeg" {
                image::codecs::jpeg::JpegEncoder::new_with_quality(&mut encoded, 85)
                    .encode_image(&resized)
                    .map_err(|error| error.to_string())?;
            } else {
                resized
                    .write_to(&mut encoded, image::ImageFormat::Png)
                    .map_err(|error| error.to_string())?;
            }
            let output = encoded.into_inner();
            if output.len() <= MAX_IMAGE_BYTES {
                return Ok((output, Some((width, height))));
            }
            if bound <= 256 {
                return Err("resized image still exceeds 700 KiB".to_owned());
            }
            bound = (bound / 2).max(256);
        }
    })
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => return ToolOutcome::new(format!("image processing failed: {error}"), false),
        Err(error) => return ToolOutcome::new(format!("image processing failed: {error}"), false),
    };
    let (output_bytes, original_dimensions) = processed;
    let output_mime = if original_dimensions.is_some() && mime != "image/jpeg" {
        "image/png"
    } else {
        mime
    };
    let mut item = json!({
        "path": path_value,
        "mime": output_mime,
        "data": STANDARD.encode(&output_bytes),
        "detail": detail,
    });
    if let Some((width, height)) = original_dimensions {
        item["resized"] = json!(true);
        item["width"] = json!(width);
        item["height"] = json!(height);
    }
    ToolOutcome {
        model: format!("image {path_value} ({output_mime}, {} bytes)", output_bytes.len()),
        success: true,
        item,
    }
}

pub async fn read_file(input: Value, root: &Path, default_cwd: &Path) -> ToolOutcome {
    let parsed = match object_args(&input, &["path", "offset", "limit"]) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let Some(path) = parsed.get("path").and_then(Value::as_str) else {
        return ToolOutcome::new("path is required and must be a string", false);
    };
    let path = match resolve(path, default_cwd, root) {
        Ok(p) => p,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let bytes = match tokio::fs::read(&path).await {
        Ok(b) => b,
        Err(e) => return ToolOutcome::new(format!("read failed: {e}"), false),
    };
    if bytes.iter().take(8192).any(|b| *b == 0) {
        return ToolOutcome::new(format!("binary file, {} bytes", bytes.len()), true);
    }
    let text = String::from_utf8_lossy(&bytes);
    let offset = parsed
        .get("offset")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let limit = parsed.get("limit").and_then(Value::as_u64).unwrap_or(2000) as usize;
    let selected = text
        .lines()
        .enumerate()
        .skip(offset - 1)
        .take(limit)
        .map(|(i, line)| format!("     {}\t{}", i + 1, line))
        .collect::<Vec<_>>()
        .join("\n");
    ToolOutcome::new(selected, true)
}

pub async fn list_dir(input: Value, root: &Path, default_cwd: &Path) -> ToolOutcome {
    let parsed = match object_args(&input, &["path", "depth", "limit", "include_ignored"]) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let Some(value) = parsed.get("path").and_then(Value::as_str) else {
        return ToolOutcome::new("path is required and must be a string", false);
    };
    let path = match resolve(value, default_cwd, root) {
        Ok(p) => p,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let depth = parsed
        .get("depth")
        .and_then(Value::as_u64)
        .unwrap_or(2)
        .clamp(1, 5) as usize;
    let limit = parsed.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize;
    let include = parsed
        .get("include_ignored")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ignored = if include {
        Vec::new()
    } else {
        ignored_paths(root).await
    };
    let mut entries = Vec::new();
    walk(&path, &path, 0, depth, &ignored, &mut entries, limit);
    ToolOutcome::new(entries.join("\n"), true)
}

pub async fn grep_files(input: Value, root: &Path, default_cwd: &Path) -> ToolOutcome {
    let parsed = match object_args(&input, &["pattern", "path", "glob", "limit"]) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let Some(pattern) = parsed.get("pattern").and_then(Value::as_str) else {
        return ToolOutcome::new("pattern is required and must be a string", false);
    };
    let path = parsed.get("path").and_then(Value::as_str).unwrap_or(".");
    let path = match resolve(path, default_cwd, root) {
        Ok(p) => p,
        Err(e) => return ToolOutcome::new(e, false),
    };
    let limit = parsed.get("limit").and_then(Value::as_u64).unwrap_or(200) as usize;
    let mut cmd = Command::new("grep");
    cmd.args(["-rnE", "--exclude-dir=.git", "--", pattern]).arg(&path);
    let output = match cmd.output().await {
        Ok(o) => o,
        Err(e) => return ToolOutcome::new(format!("grep failed: {e}"), false),
    };
    if !output.status.success() && output.status.code() != Some(1) {
        return ToolOutcome::new(String::from_utf8_lossy(&output.stderr).into_owned(), false);
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let mut lines = Vec::new();
    for line in raw.lines() {
        if let Some((file, rest)) = line.split_once(':') {
            if let Some((ln, text)) = rest.split_once(':') {
                let rel = Path::new(file)
                    .strip_prefix(root.canonicalize().unwrap_or_else(|_| root.to_path_buf()))
                    .unwrap_or(Path::new(file));
                let rel = rel.to_string_lossy();
                let formatted = format!("{rel}:{ln}:{text}");
                if let Some(glob) = parsed.get("glob").and_then(Value::as_str) {
                    if !simple_glob(glob, &rel) {
                        continue;
                    }
                }
                lines.push(formatted);
                if lines.len() >= limit {
                    break;
                }
            }
        }
    }
    ToolOutcome::new(lines.join("\n"), true)
}

fn object_args<'a>(
    input: &'a Value,
    allowed: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, String> {
    let object = input.as_object().ok_or("input must be an object")?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("unknown field: {key}"));
    }
    Ok(object)
}
fn resolve(value: &str, cwd: &Path, root: &Path) -> Result<PathBuf, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("workspace unavailable: {e}"))?;
    let p = Path::new(value);
    let p = if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    };
    let p = p
        .canonicalize()
        .map_err(|_| "path outside workspace".to_owned())?;
    if !p.starts_with(root) {
        return Err("path outside workspace".into());
    }
    Ok(p)
}
fn walk(
    base: &Path,
    current: &Path,
    level: usize,
    max_depth: usize,
    ignored: &[PathBuf],
    out: &mut Vec<String>,
    limit: usize,
) {
    if out.len() >= limit || level >= max_depth {
        return;
    }
    let Ok(entries) = std::fs::read_dir(current) else {
        return;
    };
    let mut entries = entries.filter_map(Result::ok).collect::<Vec<_>>();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" || ignored.iter().any(|p| p == &path) {
            continue;
        }
        let Ok(ty) = entry.file_type() else { continue };
        out.push(format!(
            "{}{}{}",
            "  ".repeat(level),
            name,
            if ty.is_dir() { "/" } else { "" }
        ));
        if ty.is_dir() {
            walk(base, &path, level + 1, max_depth, ignored, out, limit)
        }
    }
    let _ = base;
}
async fn ignored_paths(root: &Path) -> Vec<PathBuf> {
    let Ok(root) = root.canonicalize() else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    collect_paths(&root, &root, &mut paths);
    if paths.is_empty() {
        return paths;
    }
    let mut cmd = Command::new("git");
    let Ok(mut child) = cmd
        .current_dir(&root)
        .args(["check-ignore", "--stdin", "-z"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    let Some(mut stdin) = child.stdin.take() else {
        return Vec::new();
    };
    let mut input = Vec::new();
    for path in &paths {
        if let Ok(relative) = path.strip_prefix(&root) {
            input.extend_from_slice(relative.to_string_lossy().as_bytes());
            input.push(0);
        }
    }
    let _ = stdin.write_all(&input).await;
    drop(stdin);
    let Ok(output) = child.wait_with_output().await else {
        return Vec::new();
    };
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|p| !p.is_empty())
        .map(|p| root.join(String::from_utf8_lossy(p).as_ref()))
        .collect()
}
fn collect_paths(root: &Path, current: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(current) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == ".git") {
            continue;
        }
        out.push(path.clone());
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            collect_paths(root, &path, out)
        }
    }
    let _ = root;
}
fn simple_glob(glob: &str, path: &str) -> bool {
    if glob == "*" || glob == "**/*" {
        return true;
    }
    if let Some(ext) = glob.strip_prefix("*") {
        return path.ends_with(ext);
    }
    path == glob || path.ends_with(&format!("/{glob}"))
}
