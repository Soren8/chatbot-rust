//! Compose topology parsed as YAML: the webserver shares the host network
//! and resolves through the DNS sidecar.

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
