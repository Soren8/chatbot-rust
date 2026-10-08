use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chatbot_core::github::{
    app_jwt, check_installation, check_user_token, mint_installation_token, permissions_for,
    GitPermission, GithubAppConfig, GithubError, GithubHttp, MintedToken,
};
use ring::signature::{RsaKeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Mutex;

const TEST_KEY: &str = include_str!("fixtures/github_app_test_key.pem");

#[derive(Clone)]
struct Call {
    method: String,
    url: String,
    bearer: String,
    body: Option<Value>,
}

struct FakeHttp {
    calls: Mutex<Vec<Call>>,
    response: Mutex<(u16, Value)>,
}

impl FakeHttp {
    fn new(status: u16, response: Value) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            response: Mutex::new((status, response)),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn set_response(&self, status: u16, response: Value) {
        *self.response.lock().unwrap() = (status, response);
    }
}

impl GithubHttp for FakeHttp {
    fn request(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), GithubError> {
        self.calls.lock().unwrap().push(Call {
            method: method.to_owned(),
            url: url.to_owned(),
            bearer: bearer.to_owned(),
            body: body.cloned(),
        });
        Ok(self.response.lock().unwrap().clone())
    }
}

fn config() -> GithubAppConfig {
    GithubAppConfig {
        app_id: "12345".into(),
        private_key_pem: TEST_KEY.into(),
    }
}

fn decode(part: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(part).unwrap()
}

#[test]
fn app_jwt_has_expected_claims_and_valid_signature() {
    let config = config();
    let now = 1_700_000_000;
    let jwt = app_jwt(&config, now).unwrap();
    let parts: Vec<_> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        serde_json::from_slice::<Value>(&decode(parts[0])).unwrap(),
        json!({"alg":"RS256","typ":"JWT"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&decode(parts[1])).unwrap(),
        json!({"iat":now-60,"exp":now+540,"iss":"12345"})
    );

    let pair = RsaKeyPair::from_der(&pem_der(TEST_KEY, "RSA PRIVATE KEY")).unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pair.public().as_ref())
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &decode(parts[2]),
        )
        .unwrap();
}

fn pem_der(pem: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    assert!(pem.contains(&begin) && pem.contains(&end));
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

#[test]
fn both_pem_forms_parse_and_garbage_fails() {
    assert!(app_jwt(&config(), 1000).is_ok());
    let output = Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = output else {
        return;
    };
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(TEST_KEY.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    if !result.status.success() {
        return;
    }
    let pkcs8 = String::from_utf8(result.stdout).unwrap();
    let config = GithubAppConfig {
        app_id: "12345".into(),
        private_key_pem: pkcs8,
    };
    assert!(app_jwt(&config, 1000).is_ok());
    let garbage = GithubAppConfig {
        app_id: "12345".into(),
        private_key_pem: "garbage".into(),
    };
    assert!(matches!(app_jwt(&garbage, 1000), Err(GithubError::Key(_))));
}

#[test]
fn mint_sends_scoped_requests_and_returns_token() {
    for (permission, expected) in [
        (GitPermission::Read, json!({"contents":"read"})),
        (GitPermission::Write, json!({"contents":"write"})),
        (
            GitPermission::PullRequest,
            json!({"contents":"read","pull_requests":"write"}),
        ),
    ] {
        assert_eq!(Value::Object(permissions_for(permission)), expected);
        let http = FakeHttp::new(
            201,
            json!({"token":"secret-token", "expires_at":"tomorrow"}),
        );
        let repositories = vec!["repo-one".to_owned()];
        let minted = mint_installation_token(
            &http,
            "https://api.github.test/",
            &config(),
            42,
            &repositories,
            permission,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(&*minted.token, "secret-token");
        assert_eq!(minted.expires_at, "tomorrow");
        let calls = http.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].method, "POST");
        assert_eq!(
            calls[0].url,
            "https://api.github.test/app/installations/42/access_tokens"
        );
        assert_eq!(
            calls[0].body,
            Some(json!({"repositories":["repo-one"],"permissions":expected}))
        );
        assert_eq!(calls[0].bearer.split('.').count(), 3);
    }
}

#[test]
fn mint_maps_statuses_and_rejects_bad_repository_before_http() {
    for (status, response, expected) in [
        (401, json!({}), "unauthorized"),
        (404, json!({}), "not-found"),
        (422, json!({"message":"bad request"}), "rejected"),
        (500, json!({}), "http"),
    ] {
        let http = FakeHttp::new(status, response);
        let result = mint_installation_token(
            &http,
            "https://api.github.test",
            &config(),
            1,
            &["repo".into()],
            GitPermission::Read,
            10,
        );
        match (expected, result.unwrap_err()) {
            ("unauthorized", GithubError::Unauthorized) | ("not-found", GithubError::NotFound) => {}
            ("rejected", GithubError::Rejected(message)) => assert_eq!(message, "bad request"),
            ("http", GithubError::Http(500)) => {}
            (kind, error) => panic!("unexpected {kind} result: {error:?}"),
        }
    }
    let http = FakeHttp::new(201, json!({}));
    let result = mint_installation_token(
        &http,
        "https://api.github.test",
        &config(),
        1,
        &["owner/repo".into()],
        GitPermission::Read,
        10,
    );
    assert!(matches!(result, Err(GithubError::InvalidRepository(_))));
    assert!(http.calls().is_empty());
}

#[test]
fn debug_redacts_app_key_and_minted_token() {
    let mut app = config();
    app.private_key_pem = "private-key-secret".into();
    assert!(!format!("{app:?}").contains("private-key-secret"));
    let minted = MintedToken {
        token: zeroize::Zeroizing::new("github-token-secret".to_owned()),
        expires_at: "later".into(),
    };
    assert!(!format!("{minted:?}").contains("github-token-secret"));
}

#[test]
fn check_methods_parse_github_responses() {
    let http = FakeHttp::new(
        200,
        json!({"repositories":[{"full_name":"owner/one"},{"full_name":"org/two"}]}),
    );
    assert_eq!(
        check_installation(&http, "https://api.github.test/", "installation-token").unwrap(),
        vec!["owner/one", "org/two"]
    );
    let calls = http.calls();
    assert_eq!(calls[0].method, "GET");
    assert_eq!(
        calls[0].url,
        "https://api.github.test/installation/repositories"
    );
    assert_eq!(calls[0].bearer, "installation-token");

    http.set_response(200, json!({"login":"alice"}));
    assert_eq!(
        check_user_token(&http, "https://api.github.test", "user-token").unwrap(),
        "alice"
    );
    let calls = http.calls();
    assert_eq!(calls[1].url, "https://api.github.test/user");
}
