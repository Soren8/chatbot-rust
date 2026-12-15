//! Distribution inputs parsed as structured data: the shared native origin
//! config and the versioned Capacitor manifests. No network, no npm/gradle
//! invocation.
//!
//! Native origins: the build flavor is the single authority. The tracked
//! root `capacitor.config.json` defines BOTH `serverUrls` entries (emulator
//! + physical) with no ambiguous `server.url` override.

const CAPACITOR_CONFIG: &str = include_str!("../../../capacitor.config.json");

const PACKAGE_JSON: &str = include_str!("../../../package.json");
const PACKAGE_LOCK_JSON: &str = include_str!("../../../package-lock.json");

/// Canonical emulator origin: dev-machine loopback, never Tailnet.
const EMULATOR_URL: &str = "http://10.0.2.2:80";
/// Canonical physical origin: Tailscale Serve https (secure context for WebCodecs).
const PHYSICAL_URL: &str = "https://desktop-1.tailfc0df0.ts.net";

#[test]
fn capacitor_config_defines_both_server_urls_without_ambiguous_override() {
    let config: serde_json::Value =
        serde_json::from_str(CAPACITOR_CONFIG).expect("root capacitor.config.json must parse as JSON");
    let server_url = config
        .get("server")
        .and_then(|server| server.get("url"))
        .and_then(|url| url.as_str());
    assert!(
        server_url.is_none(),
        "capacitor.config.json must not carry a single ambiguous server.url override \
         (build flavor selects the origin); got `{server_url:?}`"
    );
    let urls = config
        .get("serverUrls")
        .expect("capacitor.config.json must define serverUrls with emulator + physical");
    assert_eq!(
        urls.get("emulator").and_then(|v| v.as_str()),
        Some(EMULATOR_URL),
        "serverUrls.emulator must stay the dev-machine loopback"
    );
    assert_eq!(
        urls.get("physical").and_then(|v| v.as_str()),
        Some(PHYSICAL_URL),
        "serverUrls.physical must stay the Tailscale Serve https origin"
    );
    let emulator = urls["emulator"].as_str().unwrap();
    let physical = urls["physical"].as_str().unwrap();
    assert!(
        !emulator.contains("ts.net"),
        "the emulator always runs on the dev machine without Tailscale"
    );
    assert!(
        emulator.starts_with("http://"),
        "emulator origin stays plain HTTP loopback; got `{emulator}`"
    );
    assert!(
        physical.starts_with("https://"),
        "physical origin must stay https (WebView secure context); got `{physical}`"
    );
}

fn package_json_dependencies() -> serde_json::Value {
    serde_json::from_str(PACKAGE_JSON).expect("root package.json must parse as JSON")
}

#[test]
fn capacitor_lockfile_requirements_match_manifest() {
    let manifest = package_json_dependencies();
    let deps = manifest
        .get("dependencies")
        .expect("root package.json must declare dependencies");
    let lock: serde_json::Value =
        serde_json::from_str(PACKAGE_LOCK_JSON).expect("root package-lock.json must parse as JSON");
    let packages = lock
        .get("packages")
        .expect("package-lock.json must have a packages map");
    let lock_root_deps = packages
        .get("")
        .and_then(|root| root.get("dependencies"))
        .expect("package-lock.json root entry must declare dependencies");
    // Stale-lock guard only; npm owns semver/integrity resolution.
    for pkg in ["@capacitor/android", "@capacitor/cli", "@capacitor/core"] {
        let declared = deps
            .get(pkg)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("root package.json must declare {pkg}"));
        assert!(
            !declared.trim().is_empty(),
            "package.json must declare non-empty {pkg} requirement"
        );
        let locked_req = lock_root_deps
            .get(pkg)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("package-lock.json root entry must require {pkg}"));
        assert_eq!(locked_req, declared,
            "lock root requirement for {pkg} must mirror package.json (`{declared}` vs `{locked_req}`)");
        let key = format!("node_modules/{pkg}");
        let version = packages
            .get(key.as_str())
            .and_then(|e| e.get("version"))
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("package-lock.json must pin {key} to a version"));
        assert!(
            !version.trim().is_empty(),
            "lock entry {key} must carry a non-empty version"
        );
    }
}

/// GHSA-w5hq-g745-h8pq: every installed uuid copy must be fixed stable >=11.1.1.
#[test]
fn installed_uuid_copies_are_fixed_stable() {
    let lock: serde_json::Value = serde_json::from_str(PACKAGE_LOCK_JSON).expect("lock must parse");
    let packages = lock
        .get("packages")
        .and_then(|p| p.as_object())
        .expect("lock must have packages");
    for (path, entry) in packages {
        if path != "node_modules/uuid" && !path.ends_with("/node_modules/uuid") {
            continue;
        }
        let version = entry
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("{path} must carry a version"));
        assert!(
            stable_version(version) >= (11, 1, 1),
            "{path} must be fixed stable >=11.1.1; got `{version}`"
        );
    }
}

fn stable_version(raw: &str) -> (u64, u64, u64) {
    assert!(
        !raw.contains('-') && !raw.contains('+'),
        "uuid must be stable, got `{raw}`"
    );
    let parts: Vec<&str> = raw.split('.').collect();
    assert!(
        parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        "uuid must be strict X.Y.Z, got `{raw}`"
    );
    (
        parts[0].parse().unwrap(),
        parts[1].parse().unwrap(),
        parts[2].parse().unwrap(),
    )
}
