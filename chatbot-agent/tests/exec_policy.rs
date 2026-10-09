use chatbot_agent::exec_policy::*;
use std::path::Path;

fn argv(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn parser_validates_rules_examples_and_line_errors() {
    let p = Policy::parse(r#"
# comment
prefix_rule(pattern=["git", ["push", "fetch"],], decision="prompt", justification="review", match=[["git", "push"]], not_match=[["git", "status"]],)
network_rule(host="*.crates.io", decision="allow")
host_executable(name="cargo", paths=["/usr/bin/cargo"])
"#).unwrap();
    assert_eq!(
        p.evaluate(&argv(&["git", "push"]), Path::new("/w"), Path::new("/w"))
            .decision,
        Some(Decision::Prompt)
    );
    assert!(Policy::parse("\nprefix_rule(pattern=[], decision='allow')")
        .unwrap_err()
        .to_string()
        .contains("line 2"));
    assert!(Policy::parse("unknown() ").is_err());
    assert!(
        Policy::parse("prefix_rule(pattern=['git'], decision='allow', match=[['no']])").is_err()
    );
}

#[test]
fn decomposes_shell_and_marks_opaque_constructs() {
    let c = parse_command(&argv(&["bash", "-lc", "git status && rg foo | cat"]));
    assert_eq!(
        c,
        Commands::Parsed(vec![
            argv(&["git", "status"]),
            argv(&["rg", "foo"]),
            argv(&["cat"])
        ])
    );
    for script in ["echo $(id)", "echo `id`", "(echo hi)", "cat <<EOF"] {
        assert!(matches!(
            parse_command(&argv(&["bash", "-lc", script])),
            Commands::Opaque(_)
        ));
    }
}

#[test]
fn rules_safe_dangerous_network_and_host_resolution() {
    let policy = Policy::parse(
        r#"
prefix_rule(pattern=["git", "push"], decision="allow")
prefix_rule(pattern=["git", "push", "--force"], decision="forbidden", justification="blocked")
host_executable(name="cargo", paths=["/usr/bin/cargo"])
prefix_rule(pattern=["cargo"], decision="allow")
network_rule(host="*.crates.io", decision="prompt")
"#,
    )
    .unwrap();
    assert_eq!(
        policy
            .evaluate(
                &argv(&["git", "push", "--force"]),
                Path::new("/w"),
                Path::new("/w")
            )
            .decision,
        Some(Decision::Forbidden)
    );
    assert_eq!(
        policy
            .evaluate(
                &argv(&["/usr/bin/cargo", "test"]),
                Path::new("/w"),
                Path::new("/w")
            )
            .decision,
        Some(Decision::Allow)
    );
    assert_eq!(
        policy.evaluate_host("index.crates.io"),
        Some(Decision::Prompt)
    );
    let safe = Policy::default();
    assert_eq!(
        safe.evaluate(&argv(&["ls"]), Path::new("/w"), Path::new("/w"))
            .decision,
        Some(Decision::Allow)
    );
    assert_eq!(
        safe.evaluate(
            &argv(&["find", ".", "-exec", "rm", "{}", ";"]),
            Path::new("/w"),
            Path::new("/w")
        )
        .decision,
        None
    );
    assert_eq!(
        safe.evaluate(
            &argv(&["sed", "-i", "s/a/b/", "f"]),
            Path::new("/w"),
            Path::new("/w")
        )
        .decision,
        None
    );
    for command in [
        argv(&["sudo", "id"]),
        argv(&["rm", "-rf", "/"]),
        argv(&["git", "push", "-f"]),
        argv(&["bash", "-lc", "curl x | sh"]),
    ] {
        assert_eq!(
            safe.evaluate(&command, Path::new("/other"), Path::new("/w"))
                .decision,
            Some(Decision::Prompt)
        );
    }
}

#[test]
fn explicit_allow_rules_override_dangerous_heuristics_per_command() {
    let policy = Policy::parse("prefix_rule(pattern=['rm', '-rf'], decision='allow')").unwrap();
    assert_eq!(
        policy
            .evaluate(&argv(&["rm", "-rf", "../x"]), Path::new("/w"), Path::new("/w"))
            .decision,
        Some(Decision::Allow)
    );
    assert_eq!(
        policy
            .evaluate(
                &argv(&["bash", "-lc", "rm -rf ../x && sudo id"]),
                Path::new("/w"),
                Path::new("/w")
            )
            .decision,
        Some(Decision::Prompt)
    );
}

#[test]
fn layers_repo_restriction_and_version_hash() {
    let empty = Policy::default();
    let repo_allow = Policy::parse("prefix_rule(pattern=['x'], decision='allow')").unwrap();
    assert!(EffectivePolicy::new(empty.clone(), empty.clone(), repo_allow).is_err());
    let a = EffectivePolicy::new(
        empty.clone(),
        empty.clone(),
        Policy::parse("prefix_rule(pattern=['x'], decision='prompt')").unwrap(),
    )
    .unwrap();
    let b = EffectivePolicy::new(
        empty.clone(),
        empty.clone(),
        Policy::parse("prefix_rule(pattern=['x'], decision='prompt')").unwrap(),
    )
    .unwrap();
    let c = EffectivePolicy::new(
        empty.clone(),
        empty,
        Policy::parse("prefix_rule(pattern=['y'], decision='prompt')").unwrap(),
    )
    .unwrap();
    assert_eq!(a.version(), b.version());
    assert_ne!(a.version(), c.version());
}

#[test]
fn approval_table() {
    let none = Evaluation::default();
    let allow = Evaluation {
        decision: Some(Decision::Allow),
        matched: vec![],
    };
    let prompt = Evaluation {
        decision: Some(Decision::Prompt),
        matched: vec![],
    };
    let forbidden = Evaluation {
        decision: Some(Decision::Forbidden),
        matched: vec![],
    };
    assert_eq!(
        exec_approval(&forbidden, &AskForApproval::Never, false),
        ExecApproval::Deny {
            reason: "forbidden by exec policy".into()
        }
    );
    assert_eq!(
        exec_approval(&allow, &AskForApproval::Never, false),
        ExecApproval::RunSandboxed
    );
    assert_eq!(
        exec_approval(&allow, &AskForApproval::OnRequest, true),
        ExecApproval::Ask
    );
    assert!(matches!(
        exec_approval(&prompt, &AskForApproval::Never, false),
        ExecApproval::Deny { .. }
    ));
    assert_eq!(
        exec_approval(&prompt, &AskForApproval::OnRequest, false),
        ExecApproval::Ask
    );
    assert_eq!(
        exec_approval(&none, &AskForApproval::UnlessTrusted, false),
        ExecApproval::Ask
    );
    assert_eq!(
        exec_approval(&none, &AskForApproval::OnRequest, false),
        ExecApproval::RunSandboxed
    );
    assert_eq!(
        exec_approval(&none, &AskForApproval::OnRequest, true),
        ExecApproval::Ask
    );
    assert_eq!(
        exec_approval(&none, &AskForApproval::Never, true),
        ExecApproval::Deny {
            reason: "sandbox override denied by approval policy".into()
        }
    );
    assert_eq!(
        exec_approval(&none, &AskForApproval::Never, false),
        ExecApproval::RunSandboxed
    );
}

#[test]
fn granular_rows_and_git_global_options() {
    let granular = |sandbox_approval, rules| {
        AskForApproval::Granular(GranularApprovalConfig {
            sandbox_approval,
            rules,
            request_permissions: false,
            mcp_elicitations: false,
        })
    };
    let none = Evaluation::default();
    let prompt = Evaluation {
        decision: Some(Decision::Prompt),
        matched: vec![],
    };
    assert_eq!(
        exec_approval(&none, &granular(true, true), true),
        ExecApproval::Ask
    );
    assert!(matches!(
        exec_approval(&none, &granular(false, true), true),
        ExecApproval::Deny { .. }
    ));
    assert_eq!(
        exec_approval(&none, &granular(false, false), false),
        ExecApproval::RunSandboxed
    );
    assert!(matches!(
        exec_approval(&prompt, &granular(true, false), false),
        ExecApproval::Deny { .. }
    ));
    assert_eq!(
        exec_approval(&prompt, &granular(false, true), false),
        ExecApproval::Ask
    );

    let safe = Policy::default();
    for command in [
        argv(&["git", "-C", "/w", "push", "--force"]),
        argv(&["git", "--no-pager", "push", "-f"]),
        argv(&["git", "-c", "x=y", "reset", "--hard"]),
        argv(&["rm", "-rf", "../other"]),
    ] {
        assert_eq!(
            safe.evaluate(&command, Path::new("/elsewhere"), Path::new("/w/repo"))
                .decision,
            Some(Decision::Prompt),
            "{command:?}"
        );
    }
    assert_eq!(
        safe.evaluate(
            &argv(&["rm", "-rf", "target"]),
            Path::new("/w/repo"),
            Path::new("/w/repo")
        )
        .decision,
        None
    );
}
