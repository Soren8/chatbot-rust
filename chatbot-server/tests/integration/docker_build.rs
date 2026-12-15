//! Compose topology parsed as YAML: the webserver shares the host network
//! and resolves through the DNS sidecar. Also guards the image build recipe
//! (toolchain pin, config-version label default) and the Helm upgrade
//! strategy.

#[test]
fn webserver_uses_host_network_with_sidecar_resolver() {
    let compose: serde_yaml::Value = serde_yaml::from_str(include_str!("../../../docker-compose.yml")).unwrap();
    let web = &compose["services"]["webserver"];
    assert_eq!(web["network_mode"].as_str(), Some("host"));
    for key in ["ports", "dns", "networks", "extra_hosts"] {
        assert!(!web.as_mapping().unwrap().contains_key(serde_yaml::Value::from(key)), "host webserver must not use {key}");
    }
    let resolver = web["volumes"].as_sequence().unwrap().iter()
        .find(|mount| mount["target"].as_str() == Some("/etc/resolv.conf"))
        .expect("host webserver needs a sidecar resolver bind");
    assert_eq!(resolver["source"].as_str(), Some("${WEB_RESOLV_CONF:-./dns/host-resolv.conf}"));
    assert_eq!(resolver["read_only"].as_bool(), Some(true));
    assert_eq!(include_str!("../../../dns/host-resolv.conf"), "nameserver 172.29.0.53\n");
    assert!(
        compose["services"]["voice-service"].is_null(),
        "voice runs from the standalone chatbot-voice repo, not this compose"
    );
}

/// Docker's default driver refuses cache exports, so `docker compose build`
/// must not request one. CI adds its export in
/// `deploy/compose/docker-compose.ci.override.yml`.
#[test]
fn base_compose_builds_without_cache_export() {
    let compose: serde_yaml::Value = serde_yaml::from_str(include_str!("../../../docker-compose.yml")).unwrap();
    for (name, service) in compose["services"].as_mapping().unwrap() {
        assert!(service["build"]["cache_to"].is_null(), "{name:?} must not set build.cache_to");
    }
}

const DOCKERFILE: &str = include_str!("../../../Dockerfile");

/// The toolchain file must name the exact compiler of the digest-pinned base
/// image; a floating channel makes rustup download a different compiler.
#[test]
fn rust_toolchain_channel_matches_pinned_base_image() {
    let image_version = DOCKERFILE
        .lines()
        .find_map(|line| line.strip_prefix("FROM rust:"))
        .and_then(|rest| rest.split(['-', '@']).next())
        .expect("Dockerfile must build FROM a rust:<version> image");
    let channel = include_str!("../../../rust-toolchain.toml")
        .lines()
        .find_map(|line| line.trim().strip_prefix("channel"))
        .and_then(|rest| rest.trim().strip_prefix('='))
        .map(|value| value.trim().trim_matches('"'))
        .expect("rust-toolchain.toml must set channel");
    assert_eq!(channel, image_version);
}

/// Images built without the CI build arg must still carry the current
/// `chat.config_version` label.
#[test]
fn dockerfile_config_version_default_matches_repo_file() {
    let default = DOCKERFILE
        .lines()
        .find_map(|line| line.trim().strip_prefix("ARG CONFIG_VERSION="))
        .expect("Dockerfile must declare ARG CONFIG_VERSION with a default");
    assert_eq!(default.trim(), include_str!("../../../.config-version").trim());
}

/// One replica with hostNetwork and a ReadWriteOnce PVC cannot surge: the old
/// pod must stop before the new one starts.
#[test]
fn helm_webserver_deployment_recreates_on_upgrade() {
    let template = include_str!("../../../deploy/helm/chatbot/templates/webserver-deployment.yaml");
    let spec = template.split_once("\nspec:\n").expect("deployment spec").1;
    let pod_template = spec.split_once("\n  template:\n").expect("pod template").0;
    assert!(
        pod_template.contains("\n  strategy:\n    type: Recreate\n"),
        "webserver Deployment must use strategy.type Recreate"
    );
}
