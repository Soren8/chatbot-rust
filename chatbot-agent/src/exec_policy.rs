use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Prompt,
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub line: usize,
    pub message: String,
}
impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}
impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatternPart {
    One(String),
    Any(Vec<String>),
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrefixRule {
    pattern: Vec<PatternPart>,
    decision: Decision,
    justification: String,
    match_examples: Vec<Vec<String>>,
    not_match: Vec<Vec<String>>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkRule {
    host: String,
    decision: Decision,
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostExecutable {
    name: String,
    paths: Vec<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    prefixes: Vec<PrefixRule>,
    networks: Vec<NetworkRule>,
    executables: Vec<HostExecutable>,
}

impl Policy {
    pub fn parse(source: &str) -> Result<Self, PolicyError> {
        let mut p = Parser::new(source)?;
        let mut policy = Policy::default();
        while p.peek().is_some() {
            let name = p.ident()?;
            p.expect("(")?;
            let mut args = BTreeMap::new();
            while !p.take(")") {
                let key = p.ident()?;
                p.expect("=")?;
                let value = p.value()?;
                if args.insert(key.clone(), value).is_some() {
                    return Err(p.err(format!("duplicate argument {key}")));
                }
                if p.take(")") {
                    break;
                }
                p.expect(",")?;
                if p.take(")") {
                    break;
                }
            }
            match name.as_str() {
                "prefix_rule" => {
                    let pattern = match take(&mut args, "pattern", &p)? {
                        Value::List(v) => v
                            .into_iter()
                            .map(|x| match x {
                                Value::Str(s) => Ok(PatternPart::One(s)),
                                Value::List(v) => v
                                    .into_iter()
                                    .map(as_string)
                                    .collect::<Result<Vec<_>, _>>()
                                    .map(PatternPart::Any),
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                        _ => return Err(p.err("pattern must be a list")),
                    };
                    if pattern.is_empty() {
                        return Err(p.err("empty pattern"));
                    }
                    let decision = as_decision(take(&mut args, "decision", &p)?, &p)?;
                    let justification = match args.remove("justification") {
                        Some(Value::Str(s)) => s,
                        None => String::new(),
                        _ => return Err(p.err("justification must be a string")),
                    };
                    let match_examples = examples(args.remove("match"), &p)?;
                    let not_match = examples(args.remove("not_match"), &p)?;
                    no_unknown(args, &p)?;
                    let rule = PrefixRule {
                        pattern,
                        decision,
                        justification,
                        match_examples,
                        not_match,
                    };
                    for ex in &rule.match_examples {
                        if !matches_prefix(&rule.pattern, ex) {
                            return Err(p.err("match example does not match pattern"));
                        }
                    }
                    for ex in &rule.not_match {
                        if matches_prefix(&rule.pattern, ex) {
                            return Err(p.err("not_match example matches pattern"));
                        }
                    }
                    policy.prefixes.push(rule);
                }
                "network_rule" => {
                    let host = as_string(take(&mut args, "host", &p)?)?;
                    let decision = as_decision(take(&mut args, "decision", &p)?, &p)?;
                    no_unknown(args, &p)?;
                    policy.networks.push(NetworkRule {
                        host: host.to_ascii_lowercase(),
                        decision,
                    });
                }
                "host_executable" => {
                    let name = as_string(take(&mut args, "name", &p)?)?;
                    let paths = as_strings(take(&mut args, "paths", &p)?, &p)?;
                    no_unknown(args, &p)?;
                    policy.executables.push(HostExecutable { name, paths });
                }
                _ => return Err(p.err(format!("unknown call {name}"))),
            }
        }
        Ok(policy)
    }

    pub fn merge(layers: impl IntoIterator<Item = Policy>) -> Self {
        let mut out = Self::default();
        for p in layers {
            out.prefixes.extend(p.prefixes);
            out.networks.extend(p.networks);
            out.executables.extend(p.executables);
        }
        out
    }

    pub fn evaluate(&self, argv: &[String], cwd: &Path, workspace_root: &Path) -> Evaluation {
        evaluate_rules(self, argv, cwd, workspace_root)
    }

    pub fn evaluate_host(&self, host: &str) -> Option<Decision> {
        self.networks
            .iter()
            .filter(|r| host_matches(&r.host, host))
            .map(|r| r.decision)
            .max()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    pub source: String,
    pub justification: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Evaluation {
    pub decision: Option<Decision>,
    pub matched: Vec<MatchedRule>,
}

#[derive(Debug, Clone, Default)]
pub struct EffectivePolicy {
    policy: Policy,
}
impl EffectivePolicy {
    pub fn new(operator: Policy, user: Policy, repo: Policy) -> Result<Self, PolicyError> {
        if repo.prefixes.iter().any(|r| r.decision == Decision::Allow)
            || repo.networks.iter().any(|r| r.decision == Decision::Allow)
        {
            return Err(PolicyError {
                line: 1,
                message: "repository policy cannot allow".into(),
            });
        }
        Ok(Self {
            policy: Policy::merge([operator, user, repo]),
        })
    }
    pub fn evaluate(&self, argv: &[String], cwd: &Path, workspace_root: &Path) -> Evaluation {
        self.policy.evaluate(argv, cwd, workspace_root)
    }
    pub fn evaluate_host(&self, host: &str) -> Option<Decision> {
        self.policy.evaluate_host(host)
    }
    pub fn version(&self) -> String {
        let normalized = format!("{:?}", self.policy);
        let hash = normalized.bytes().fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
        });
        format!("{hash:016x}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Commands {
    Parsed(Vec<Vec<String>>),
    Opaque(Vec<String>),
}
pub fn parse_command(argv: &[String]) -> Commands {
    if argv.len() >= 3
        && ["bash", "sh", "zsh"].contains(
            &Path::new(&argv[0])
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(""),
        )
        && ["-c", "-lc"].contains(&argv[1].as_str())
    {
        parse_script(&argv[2])
            .map(Commands::Parsed)
            .unwrap_or_else(|| Commands::Opaque(argv.to_vec()))
    } else {
        Commands::Parsed(vec![argv.to_vec()])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AskForApproval {
    UnlessTrusted,
    OnRequest,
    Granular(GranularApprovalConfig),
    Never,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GranularApprovalConfig {
    pub sandbox_approval: bool,
    pub rules: bool,
    pub request_permissions: bool,
    pub mcp_elicitations: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecApproval {
    RunSandboxed,
    Ask,
    Deny { reason: String },
}
pub fn exec_approval(
    evaluation: &Evaluation,
    policy: &AskForApproval,
    sandbox_override: bool,
) -> ExecApproval {
    match evaluation.decision {
        Some(Decision::Forbidden) => ExecApproval::Deny {
            reason: evaluation
                .matched
                .iter()
                .find(|r| !r.justification.is_empty())
                .map(|r| r.justification.clone())
                .unwrap_or_else(|| "forbidden by exec policy".into()),
        },
        Some(Decision::Allow) => {
            if sandbox_override && !matches!(policy, AskForApproval::Never) {
                ExecApproval::Ask
            } else {
                ExecApproval::RunSandboxed
            }
        }
        Some(Decision::Prompt) => match policy {
            AskForApproval::Never
            | AskForApproval::Granular(GranularApprovalConfig { rules: false, .. }) => {
                ExecApproval::Deny {
                    reason: "prompt denied by approval policy".into(),
                }
            }
            _ => ExecApproval::Ask,
        },
        None => match (policy, sandbox_override) {
            (AskForApproval::UnlessTrusted, _) => ExecApproval::Ask,
            (AskForApproval::OnRequest | AskForApproval::Granular(_), false) => {
                ExecApproval::RunSandboxed
            }
            (AskForApproval::OnRequest, true) => ExecApproval::Ask,
            (
                AskForApproval::Granular(GranularApprovalConfig {
                    sandbox_approval: true,
                    ..
                }),
                true,
            ) => ExecApproval::Ask,
            (AskForApproval::Granular(_) | AskForApproval::Never, true) => ExecApproval::Deny {
                reason: "sandbox override denied by approval policy".into(),
            },
            (AskForApproval::Never, false) => ExecApproval::RunSandboxed,
        },
    }
}

fn evaluate_rules(policy: &Policy, argv: &[String], cwd: &Path, root: &Path) -> Evaluation {
    let commands = parse_command(argv);
    let (parts, opaque) = match commands {
        Commands::Parsed(p) => (p, false),
        Commands::Opaque(a) => (vec![a], true),
    };
    let mut found = Vec::new();
    let mut unmatched = Vec::new();
    for cmd in &parts {
        let before = found.len();
        let mut normalized = cmd.clone();
        if let Some(first) = normalized.first_mut() {
            let path = Path::new(first);
            if path.is_absolute() {
                let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if policy
                    .executables
                    .iter()
                    .any(|x| x.name == base && x.paths.iter().any(|p| p == first))
                {
                    *first = base.into();
                }
            }
        }
        for (i, rule) in policy.prefixes.iter().enumerate() {
            if (!opaque
                || rule
                    .pattern
                    .first()
                    .is_some_and(|p| matches!(p, PatternPart::One(s) if s == "bash")))
                && matches_prefix(&rule.pattern, &normalized)
            {
                found.push((
                    rule.decision,
                    MatchedRule {
                        source: format!("prefix_rule:{i}"),
                        justification: rule.justification.clone(),
                    },
                ));
            }
        }
        if found.len() == before {
            unmatched.push(cmd.clone());
        }
    }
    let decision = found.iter().map(|x| x.0).max();
    let mut out = Evaluation {
        decision,
        matched: found.into_iter().map(|x| x.1).collect(),
    };
    let danger = dangerous(&unmatched, cwd, root);
    if danger && out.decision.unwrap_or(Decision::Allow) < Decision::Prompt {
        out.decision = Some(Decision::Prompt);
        out.matched.push(MatchedRule {
            source: "builtin_dangerous".into(),
            justification: "command requires review".into(),
        });
    } else if out.decision.is_none() && parts.iter().all(|command| safe_command(command)) {
        out.decision = Some(Decision::Allow);
        out.matched.push(MatchedRule {
            source: "builtin_safe".into(),
            justification: String::new(),
        });
    }
    out
}
fn dangerous(parts: &[Vec<String>], cwd: &Path, root: &Path) -> bool {
    if parts.iter().any(|c| c.first().is_some_and(|s| s == "sudo")) {
        return true;
    }
    if parts.windows(2).any(|w| {
        w[0].first().is_some_and(|s| s == "curl" || s == "wget")
            && w[1]
                .first()
                .is_some_and(|s| ["sh", "bash", "zsh"].contains(&s.as_str()))
    }) {
        return true;
    }
    for c in parts {
        if c.first().is_some_and(|s| s == "rm")
            && c.iter().skip(1).any(|s| {
                s.starts_with('-') && (s.contains('r') || s.contains('R') || s == "--recursive")
            })
        {
            for target in c.iter().skip(1).filter(|s| !s.starts_with('-')) {
                let resolved = lexical(cwd, target);
                if target == "/"
                    || target == "~"
                    || target == "$HOME"
                    || !resolved.starts_with(root)
                {
                    return true;
                }
            }
        }
        let git = git_subcommand(c);
        if git.first().is_some_and(|s| s == "push")
            && git
                .iter()
                .any(|s| s == "--force" || s == "-f" || s.starts_with("--force-with-lease"))
        {
            return true;
        }
        if git.first().is_some_and(|s| s == "reset")
            && git.iter().any(|s| s == "--hard")
            && !cwd.starts_with(root)
        {
            return true;
        }
    }
    false
}
/// Arguments from the git subcommand on, skipping global options; empty when
/// `c` is not a git invocation.
fn git_subcommand(c: &[String]) -> &[String] {
    if c.first().is_none_or(|s| s != "git") {
        return &[];
    }
    let mut index = 1;
    while let Some(arg) = c.get(index) {
        match arg.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" => {
                index += 2
            }
            _ if arg.starts_with('-') => index += 1,
            _ => return &c[index..],
        }
    }
    &[]
}

fn safe_command(c: &[String]) -> bool {
    let Some(cmd) = c.first().map(String::as_str) else {
        return false;
    };
    if [
        "ls", "cat", "head", "tail", "wc", "grep", "pwd", "echo", "true", "which", "file", "stat",
        "tree", "diff", "cut", "sort", "uniq", "nl",
    ]
    .contains(&cmd)
    {
        return true;
    }
    if cmd == "rg" {
        return !c.iter().any(|x| x == "--pre" || x == "--search-zip");
    }
    if cmd == "find" {
        return !c.iter().any(|x| {
            ["-exec", "-execdir", "-ok", "-delete"].contains(&x.as_str())
                || x.starts_with("-fprint")
        });
    }
    if cmd == "sed" {
        return c.iter().any(|x| x == "-n") && !c.iter().any(|x| x == "-i" || x.starts_with("-i"));
    }
    if cmd == "git"
        && c.len() > 1
        && ["status", "log", "diff", "show", "branch"].contains(&c[1].as_str())
    {
        if c.iter().any(|x| x == "-c" || x == "--output") {
            return false;
        }
        if c[1] == "branch"
            && c.iter()
                .any(|x| ["-d", "-D", "-m", "-M", "--delete", "--move"].contains(&x.as_str()))
        {
            return false;
        }
        return true;
    }
    false
}
fn lexical(cwd: &Path, target: &str) -> PathBuf {
    let p = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else {
        cwd.join(target)
    };
    let mut out = PathBuf::new();
    for c in p.components() {
        use std::path::Component;
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            x => out.push(x.as_os_str()),
        }
    }
    out
}
fn matches_prefix(pattern: &[PatternPart], argv: &[String]) -> bool {
    pattern.len() <= argv.len()
        && pattern.iter().zip(argv).all(|(p, a)| match p {
            PatternPart::One(s) => s == a,
            PatternPart::Any(v) => v.contains(a),
        })
}
fn host_matches(pattern: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}"))
    } else {
        pattern.eq_ignore_ascii_case(&host)
    }
}

fn parse_script(script: &str) -> Option<Vec<Vec<String>>> {
    if ["$(", "`", "(", ")", "<<", ">(", "<(", ">", "<"]
        .iter()
        .any(|x| script.contains(x))
        || script.split_whitespace().any(|w| w == "eval")
    {
        return None;
    }
    let mut commands = Vec::new();
    let mut current = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = script.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\' && q == '"' {
                word.push(chars.next()?);
            } else {
                word.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '\\' => word.push(chars.next()?),
            c if c.is_whitespace() => {
                if !word.is_empty() {
                    current.push(std::mem::take(&mut word));
                }
            }
            ';' | '|' | '&' => {
                if !word.is_empty() {
                    current.push(std::mem::take(&mut word));
                }
                if !current.is_empty() {
                    commands.push(std::mem::take(&mut current));
                }
                if (ch == '|' || ch == '&') && chars.peek() == Some(&ch) {
                    chars.next();
                }
            }
            _ => word.push(ch),
        }
    }
    if quote.is_some() {
        return None;
    }
    if !word.is_empty() {
        current.push(word);
    }
    if !current.is_empty() {
        commands.push(current);
    }
    Some(commands)
}

#[derive(Debug, Clone)]
enum Value {
    Str(String),
    List(Vec<Value>),
}
#[derive(Debug, Clone)]
struct Token {
    kind: String,
    line: usize,
}
struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    line: usize,
}
impl Parser {
    fn new(s: &str) -> Result<Self, PolicyError> {
        let mut tokens = Vec::new();
        let mut line = 1;
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\n' {
                line += 1;
                continue;
            }
            if c.is_whitespace() {
                continue;
            }
            if c == '#' {
                for x in chars.by_ref() {
                if x == '\n' {
                    line += 1;
                    break;
                }
            }
                continue;
            }
            if c == '\'' || c == '"' {
                let start = line;
                let mut v = String::new();
                loop {
                    let x = chars.next().ok_or(PolicyError {
                        line: start,
                        message: "unterminated string".into(),
                    })?;
                    if x == c {
                        break;
                    }
                    if x == '\\' {
                        let e = chars.next().ok_or(PolicyError {
                            line,
                            message: "unterminated escape".into(),
                        })?;
                        v.push(match e {
                            'n' => '\n',
                            't' => '\t',
                            x => x,
                        });
                    } else {
                        v.push(x)
                    }
                }
                tokens.push(Token {
                    kind: format!("S:{v}"),
                    line: start,
                });
                continue;
            }
            if c.is_ascii_alphabetic() || c == '_' {
                let mut v = c.to_string();
                while chars
                    .peek()
                    .is_some_and(|x| x.is_ascii_alphanumeric() || *x == '_')
                {
                    v.push(chars.next().unwrap())
                }
                tokens.push(Token {
                    kind: format!("I:{v}"),
                    line,
                });
                continue;
            }
            if "()[]=,".contains(c) {
                tokens.push(Token {
                    kind: c.to_string(),
                    line,
                });
                continue;
            }
            return Err(PolicyError {
                line,
                message: format!("unexpected character {c}"),
            });
        }
        Ok(Self {
            tokens,
            pos: 0,
            line,
        })
    }
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(|t| t.kind.as_str())
    }
    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if let Some(x) = &t {
            self.line = x.line
        }
        self.pos += usize::from(t.is_some());
        t
    }
    fn err(&self, m: impl Into<String>) -> PolicyError {
        PolicyError {
            line: self
                .tokens
                .get(self.pos.saturating_sub(1))
                .map_or(self.line, |t| t.line),
            message: m.into(),
        }
    }
    fn take(&mut self, s: &str) -> bool {
        if self.peek() == Some(s) {
            self.next();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, s: &str) -> Result<(), PolicyError> {
        if self.take(s) {
            Ok(())
        } else {
            Err(self.err(format!("expected {s}")))
        }
    }
    fn ident(&mut self) -> Result<String, PolicyError> {
        let t = self.next().ok_or_else(|| self.err("expected identifier"))?;
        t.kind
            .strip_prefix("I:")
            .map(str::to_owned)
            .ok_or_else(|| PolicyError {
                line: t.line,
                message: "expected identifier".into(),
            })
    }
    fn value(&mut self) -> Result<Value, PolicyError> {
        if let Some(t) = self.next() {
            if let Some(s) = t.kind.strip_prefix("S:") {
                return Ok(Value::Str(s.into()));
            }
            if t.kind == "[" {
                let mut v = Vec::new();
                while !self.take("]") {
                    v.push(self.value()?);
                    if self.take("]") {
                        break;
                    }
                    self.expect(",")?;
                    if self.take("]") {
                        break;
                    }
                }
                return Ok(Value::List(v));
            }
            return Err(PolicyError {
                line: t.line,
                message: "expected string or list".into(),
            });
        }
        Err(self.err("expected value"))
    }
}
fn take(args: &mut BTreeMap<String, Value>, key: &str, p: &Parser) -> Result<Value, PolicyError> {
    args.remove(key)
        .ok_or_else(|| p.err(format!("missing argument {key}")))
}
fn no_unknown(args: BTreeMap<String, Value>, p: &Parser) -> Result<(), PolicyError> {
    if let Some(k) = args.keys().next() {
        Err(p.err(format!("unknown keyword {k}")))
    } else {
        Ok(())
    }
}
fn as_string(v: Value) -> Result<String, PolicyError> {
    if let Value::Str(s) = v {
        Ok(s)
    } else {
        Err(PolicyError {
            line: 1,
            message: "expected string".into(),
        })
    }
}
fn as_strings(v: Value, p: &Parser) -> Result<Vec<String>, PolicyError> {
    if let Value::List(xs) = v {
        xs.into_iter()
            .map(|x| {
                as_string(x).map_err(|mut e| {
                    e.line = p.line;
                    e
                })
            })
            .collect()
    } else {
        Err(p.err("expected list of strings"))
    }
}
fn as_decision(v: Value, p: &Parser) -> Result<Decision, PolicyError> {
    match as_string(v)?.as_str() {
        "allow" => Ok(Decision::Allow),
        "prompt" => Ok(Decision::Prompt),
        "forbidden" => Ok(Decision::Forbidden),
        _ => Err(p.err("invalid decision")),
    }
}
fn examples(v: Option<Value>, p: &Parser) -> Result<Vec<Vec<String>>, PolicyError> {
    let Some(v) = v else { return Ok(Vec::new()) };
    let Value::List(items) = v else {
        return Err(p.err("examples must be a list"));
    };
    items.into_iter().map(|x| as_strings(x, p)).collect()
}
