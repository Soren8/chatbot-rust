use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agent_runner_protocol::{ContextDoc, SkillEntry};

const DOC_NAMES: [&str; 3] = ["AGENTS.override.md", "AGENTS.md", "CLAUDE.md"];

pub struct ContextFiles {
    pub project_root: Option<String>,
    pub docs: Vec<ContextDoc>,
    pub skills: Vec<SkillEntry>,
    pub config: Option<String>,
    pub rules: Vec<(String, String)>,
}

/// Project docs and repository skills from the project root (nearest `.git`
/// ancestor, else `cwd` alone) down to `cwd`. Docs are capped at `max_bytes`,
/// dropping or truncating the shallowest first.
pub async fn read_context_files(cwd: &Path, max_bytes: usize) -> ContextFiles {
    let cwd = cwd.to_path_buf();
    tokio::task::spawn_blocking(move || read_blocking(&cwd, max_bytes))
        .await
        .unwrap_or(ContextFiles {
            project_root: None,
            docs: Vec::new(),
            skills: Vec::new(),
            config: None,
            rules: Vec::new(),
        })
}

fn read_blocking(cwd: &Path, max_bytes: usize) -> ContextFiles {
    let project_root = cwd
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .map(Path::to_path_buf);
    let levels: Vec<PathBuf> = match &project_root {
        Some(root) => {
            let mut levels: Vec<PathBuf> = cwd
                .ancestors()
                .take_while(|dir| dir.starts_with(root))
                .map(Path::to_path_buf)
                .collect();
            levels.reverse();
            levels
        }
        None => vec![cwd.to_path_buf()],
    };

    let docs: Vec<ContextDoc> = levels
        .iter()
        .filter_map(|dir| {
            DOC_NAMES.iter().find_map(|name| {
                let path = dir.join(name);
                let contents = std::fs::read_to_string(&path).ok()?;
                Some(ContextDoc {
                    path: path.to_string_lossy().into_owned(),
                    contents,
                })
            })
        })
        .collect();

    let mut skills = BTreeMap::new();
    for dir in &levels {
        let Ok(entries) = std::fs::read_dir(dir.join(".agents/skills")) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path().join("SKILL.md");
            let Some(skill) = std::fs::read_to_string(&path)
                .ok()
                .and_then(|text| parse_skill(&text, &path))
            else {
                continue;
            };
            skills.insert(skill.name.clone(), skill);
        }
    }

    let config = project_root.as_ref().and_then(|root| {
        let path = root.join(".agents/config.toml");
        let metadata = std::fs::metadata(&path).ok()?;
        if metadata.len() > 64 * 1024 {
            return None;
        }
        std::fs::read_to_string(path).ok()
    });

    let rules = project_root.as_ref().map_or_else(Vec::new, |root| {
        let dir = root.join(".agents/rules");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut paths: Vec<_> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "rules"))
            .collect();
        paths.sort();
        paths
            .into_iter()
            .filter_map(|path| {
                if std::fs::metadata(&path).ok()?.len() > 64 * 1024 {
                    return None;
                }
                let name = path.file_name()?.to_string_lossy().into_owned();
                Some((name, std::fs::read_to_string(path).ok()?))
            })
            .take(32)
            .collect()
    });

    ContextFiles {
        project_root: project_root.map(|root| root.to_string_lossy().into_owned()),
        docs: cap(docs, max_bytes),
        skills: skills.into_values().collect(),
        config,
        rules,
    }
}

fn cap(docs: Vec<ContextDoc>, max_bytes: usize) -> Vec<ContextDoc> {
    let mut remaining = max_bytes;
    let mut kept = Vec::new();
    for mut doc in docs.into_iter().rev() {
        if remaining == 0 {
            break;
        }
        if doc.contents.len() > remaining {
            let mut end = remaining;
            while !doc.contents.is_char_boundary(end) {
                end -= 1;
            }
            doc.contents.truncate(end);
            remaining = 0;
        } else {
            remaining -= doc.contents.len();
        }
        kept.push(doc);
    }
    kept.reverse();
    kept
}

/// Reads the YAML frontmatter keys the catalog needs: `name`, `description`,
/// `metadata.short-description` and `allow_implicit_invocation`.
fn parse_skill(text: &str, path: &Path) -> Option<SkillEntry> {
    let mut lines = text.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    let mut name = None;
    let mut description = None;
    let mut short_description = None;
    let mut allow_implicit_invocation = true;
    let mut in_metadata = false;
    for line in lines {
        if line.trim() == "---" {
            break;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        let value = value
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_owned();
        if !indented {
            in_metadata = key == "metadata";
        }
        match (indented, in_metadata, key) {
            (false, _, "name") => name = Some(value),
            (false, _, "description") => description = Some(value),
            (false, _, "allow_implicit_invocation") => allow_implicit_invocation = value != "false",
            (true, true, "short-description") => short_description = Some(value),
            _ => {}
        }
    }
    Some(SkillEntry {
        name: name.filter(|name| !name.is_empty())?,
        description: short_description.or(description).unwrap_or_default(),
        path: path.to_string_lossy().into_owned(),
        allow_implicit_invocation,
        body: skill_body(text),
    })
}

/// The text after the closing frontmatter delimiter, without leading blank lines.
fn skill_body(text: &str) -> String {
    let mut rest = text;
    let mut delimiters = 0;
    while let Some((line, tail)) = rest.split_once('\n') {
        rest = tail;
        if line.trim() == "---" {
            delimiters += 1;
            if delimiters == 2 {
                return rest.trim_start_matches(['\n', '\r']).to_owned();
            }
        }
    }
    String::new()
}
