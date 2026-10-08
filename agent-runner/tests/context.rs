use agent_runner::context::read_context_files;
use std::fs;
use tempfile::tempdir;

#[tokio::test]
async fn repository_config_is_read_from_project_root_when_present() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let nested = root.join("crates/app");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(root.join(".agents")).unwrap();
    let config = "permission_profile = \"read-only\"\ndisabled_tools = [\"grep_files\"]\n";
    fs::write(root.join(".agents/config.toml"), config).unwrap();

    let report = read_context_files(&nested, 32 * 1024).await;
    assert_eq!(report.config.as_deref(), Some(config));

    let without_config = tempdir().unwrap();
    fs::create_dir_all(without_config.path().join(".git")).unwrap();
    let report = read_context_files(without_config.path(), 32 * 1024).await;
    assert_eq!(report.config, None);
}

#[tokio::test]
async fn repository_rules_are_sorted_and_capped() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".git")).unwrap();
    let rules = root.join(".agents/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(rules.join("b.rules"), "second").unwrap();
    fs::write(rules.join("a.rules"), "first").unwrap();
    fs::write(rules.join("ignored.txt"), "not a rule").unwrap();
    for index in 0..33 {
        fs::write(rules.join(format!("extra-{index:02}.rules")), "x").unwrap();
    }
    fs::write(rules.join("oversized.rules"), "x".repeat(64 * 1024 + 1)).unwrap();

    let report = read_context_files(root, 32 * 1024).await;

    assert_eq!(report.rules.len(), 32);
    assert_eq!(report.rules[0], ("a.rules".into(), "first".into()));
    assert_eq!(report.rules[1], ("b.rules".into(), "second".into()));
    assert!(!report.rules.iter().any(|(name, _)| name == "oversized.rules"));
}

#[tokio::test]
async fn docs_are_collected_from_the_project_root_down_to_cwd() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("repo");
    let nested = root.join("crates/app");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::write(dir.path().join("AGENTS.md"), "outside the repo").unwrap();
    fs::write(root.join("AGENTS.md"), "root rules").unwrap();
    fs::write(root.join("CLAUDE.md"), "ignored when AGENTS.md exists").unwrap();
    fs::write(root.join("crates/CLAUDE.md"), "crate rules").unwrap();
    fs::write(nested.join("AGENTS.md"), "app rules").unwrap();
    fs::write(nested.join("AGENTS.override.md"), "app override").unwrap();

    let report = read_context_files(&nested, 32 * 1024).await;

    assert_eq!(report.project_root.as_deref(), Some(root.to_str().unwrap()));
    let docs: Vec<_> = report
        .docs
        .iter()
        .map(|doc| (doc.path.as_str(), doc.contents.as_str()))
        .collect();
    assert_eq!(
        docs,
        vec![
            (root.join("AGENTS.md").to_str().unwrap(), "root rules"),
            (
                root.join("crates/CLAUDE.md").to_str().unwrap(),
                "crate rules"
            ),
            (
                nested.join("AGENTS.override.md").to_str().unwrap(),
                "app override"
            ),
        ]
    );
}

#[tokio::test]
async fn without_a_repository_only_cwd_is_read() {
    let dir = tempdir().unwrap();
    let cwd = dir.path().join("work");
    fs::create_dir_all(&cwd).unwrap();
    fs::write(dir.path().join("AGENTS.md"), "parent").unwrap();
    fs::write(cwd.join("AGENTS.md"), "here").unwrap();

    let report = read_context_files(&cwd, 32 * 1024).await;

    assert_eq!(report.project_root, None);
    assert_eq!(report.docs.len(), 1);
    assert_eq!(report.docs[0].contents, "here");
}

#[tokio::test]
async fn the_byte_cap_keeps_the_deepest_docs_whole() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let nested = root.join("a");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::write(root.join("AGENTS.md"), "r".repeat(30)).unwrap();
    fs::write(nested.join("AGENTS.md"), "d".repeat(20)).unwrap();

    let report = read_context_files(&nested, 25).await;

    assert_eq!(report.docs.len(), 2);
    assert_eq!(report.docs[0].contents, "r".repeat(5));
    assert_eq!(report.docs[1].contents, "d".repeat(20));

    let report = read_context_files(&nested, 10).await;
    assert_eq!(report.docs.len(), 1);
    assert_eq!(report.docs[0].contents, "d".repeat(10));
}

#[tokio::test]
async fn repository_skills_are_catalogued_with_deeper_definitions_winning() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let nested = root.join("pkg");
    fs::create_dir_all(root.join(".git")).unwrap();
    for (base, name, body) in [
        (root, "deploy", "---\nname: deploy\ndescription: Root deploy\n---\nbody"),
        (root, "review", "---\nname: review\ndescription: Long text\nmetadata:\n  short-description: Review code\nallow_implicit_invocation: false\n---\n"),
        (nested.as_path(), "deploy", "---\nname: deploy\ndescription: Package deploy\n---\n"),
        (root, "broken", "no frontmatter"),
    ] {
        let skill = base.join(".agents/skills").join(name);
        fs::create_dir_all(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), body).unwrap();
    }

    let report = read_context_files(&nested, 32 * 1024).await;

    let skills: Vec<_> = report
        .skills
        .iter()
        .map(|skill| {
            (
                skill.name.as_str(),
                skill.description.as_str(),
                skill.allow_implicit_invocation,
            )
        })
        .collect();
    assert_eq!(
        skills,
        vec![
            ("deploy", "Package deploy", true),
            ("review", "Review code", false),
        ]
    );
    assert_eq!(
        report.skills[0].path,
        nested
            .join(".agents/skills/deploy/SKILL.md")
            .to_str()
            .unwrap()
    );
}

#[tokio::test]
async fn skill_bodies_follow_the_frontmatter() {
    let dir = tempdir().unwrap();
    let skill = dir.path().join(".agents/skills/ship");
    fs::create_dir_all(&skill).unwrap();
    fs::write(
        skill.join("SKILL.md"),
        "---\nname: ship\ndescription: Ship it\n---\n\n# Ship\nRun the release.\n",
    )
    .unwrap();

    let report = read_context_files(dir.path(), 32 * 1024).await;

    assert_eq!(report.skills[0].body, "# Ship\nRun the release.\n");
}
