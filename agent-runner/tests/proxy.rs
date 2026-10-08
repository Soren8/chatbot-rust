use agent_runner::proxy::{is_denied_address, Allowlist, EgressProxy, HostRule};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn allowlist_normalizes_and_matches_globs() {
    let rules = Allowlist::parse(["CrAtEs.IO.", "*.NPMJS.ORG", "github.com:443", "bücher.example"])
        .unwrap();
    assert!(rules.decide("crates.io", 80));
    assert!(rules.decide("CRATES.IO.", 443));
    assert!(rules.decide("a.npmjs.org", 443));
    assert!(!rules.decide("npmjs.org", 443));
    assert!(rules.decide("github.com", 443));
    assert!(!rules.decide("github.com", 80));
    assert!(rules.decide("xn--bcher-kva.example", 80));
    assert!(HostRule::parse("*.Example.Org").unwrap().matches("sub.example.org", 1));
}

#[test]
fn denied_addresses_cover_restricted_ranges() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
    ] {
        assert!(is_denied_address(ip), "{ip} should be denied");
    }
    assert!(!is_denied_address("8.8.8.8".parse().unwrap()));
}

#[tokio::test]
async fn connect_allowed_host_reaches_echo_server() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.unwrap();
        let mut buf = [0; 16];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
    });
    let proxy = EgressProxy::start(Allowlist::parse([format!("127.0.0.1:{port}")]).unwrap()).await.unwrap()
        .with_address_policy(agent_runner::proxy::AddressPolicy::allow_loopback_for_tests());
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut buf = [0; 512];
    loop {
        let n = client.read(&mut buf).await.unwrap();
        response.extend_from_slice(&buf[..n]);
        if response.windows(4).any(|w| w == b"\r\n\r\n") { break; }
    }
    assert!(response.starts_with(b"HTTP/1.1 200"));
    client.write_all(b"hello").await.unwrap();
    let mut echoed = [0; 5];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");
}

#[tokio::test]
async fn disallowed_host_returns_403_and_calls_hook() {
    let called = Arc::new(AtomicBool::new(false));
    let hook_called = called.clone();
    let proxy = EgressProxy::start(Allowlist::default()).await.unwrap().on_blocked(Arc::new(move |_, _| {
        hook_called.store(true, Ordering::SeqCst);
    }));
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403"));
    assert!(called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn allowed_localhost_is_denied_under_strict_policy() {
    let proxy = EgressProxy::start(Allowlist::parse(["localhost"]).unwrap()).await.unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client.write_all(b"CONNECT localhost:80 HTTP/1.1\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403"));
}

#[tokio::test]
async fn absolute_get_forwards_through_proxy() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = server.accept().await.unwrap();
        let mut request = [0; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
    });
    let proxy = EgressProxy::start(Allowlist::parse([format!("127.0.0.1:{port}")]).unwrap()).await.unwrap()
        .with_address_policy(agent_runner::proxy::AddressPolicy::allow_loopback_for_tests());
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client.write_all(format!("GET http://127.0.0.1:{port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    assert!(response.ends_with(b"ok"));
}
