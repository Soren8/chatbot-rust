use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRule {
    host: String,
    wildcard: bool,
    port: Option<u16>,
}

impl HostRule {
    pub fn parse(rule: &str) -> Result<Self, String> {
        let (wildcard, authority) = match rule.strip_prefix("*.") {
            Some(authority) => (true, authority),
            None => (false, rule),
        };
        let url = Url::parse(&format!("http://{authority}/"))
            .map_err(|_| format!("invalid host rule: {rule}"))?;
        if !url.username().is_empty() || url.password().is_some()
            || url.path() != "/" || url.query().is_some() || url.fragment().is_some()
        {
            return Err(format!("invalid host rule: {rule}"));
        }
        let mut host = url.host_str().ok_or_else(|| format!("invalid host rule: {rule}"))?.to_ascii_lowercase();
        if host.ends_with('.') { host.pop(); }
        if host.is_empty() || host.parse::<IpAddr>().is_ok() && wildcard {
            return Err(format!("invalid host rule: {rule}"));
        }
        Ok(Self { host, wildcard, port: url.port() })
    }

    pub fn matches(&self, host: &str, port: u16) -> bool {
        let host = match normalize_host(host) {
            Some(host) => host,
            None => return false,
        };
        if self.port.is_some_and(|rule_port| rule_port != port) { return false; }
        if self.wildcard {
            host.len() > self.host.len()
                && host.ends_with(&self.host)
                && host.as_bytes().get(host.len() - self.host.len() - 1) == Some(&b'.')
        } else {
            host == self.host
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    rules: Vec<HostRule>,
}

impl Allowlist {
    pub fn parse<I, S>(rules: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Ok(Self { rules: rules.into_iter().map(|rule| HostRule::parse(rule.as_ref())).collect::<Result<_, _>>()? })
    }

    pub fn decide(&self, host: &str, port: u16) -> bool {
        self.rules.iter().any(|rule| rule.matches(host, port))
    }
}

fn normalize_host(host: &str) -> Option<String> {
    if host.is_empty() || host.contains('/') || host.contains('@') { return None; }
    let url = Url::parse(&format!("http://{host}/")).ok()?;
    let mut normalized = url.host_str()?.to_ascii_lowercase();
    if normalized.ends_with('.') { normalized.pop(); }
    Some(normalized)
}

pub fn is_denied_address(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    };
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            v.is_loopback() || v.is_private() || v.is_link_local()
                || v.is_unspecified() || v.is_multicast() || v == Ipv4Addr::BROADCAST
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99) || b == 168))
                || (a == 198 && (b == 18 || b == 19 || b == 51 && c == 100))
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(v) => {
            let segments = v.segments();
            v.is_loopback() || v.is_unspecified() || v.is_multicast()
                || v.is_unique_local() || v.is_unicast_link_local()
                || (segments[0] & 0xe000) != 0x2000
                || segments[0] == 0x2002
                || segments[0] == 0x2001 && (segments[1] == 0 || segments[1] == 0x0db8)
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub enum AddressPolicy {
    #[default]
    Strict,
    AllowLoopbackForTests,
}

impl AddressPolicy {
    pub fn allow_loopback_for_tests() -> Self { Self::AllowLoopbackForTests }

    fn denies(self, ip: IpAddr) -> bool {
        match self {
            Self::Strict => is_denied_address(ip),
            Self::AllowLoopbackForTests => {
                if ip.is_loopback() { false } else { is_denied_address(ip) }
            }
        }
    }
}

pub struct EgressProxy {
    local_addr: SocketAddr,
    accept_task: JoinHandle<()>,
    address_policy: Arc<RwLock<AddressPolicy>>,
    on_blocked: Arc<RwLock<Option<Arc<dyn Fn(&str, u16) + Send + Sync>>>>,
}

impl EgressProxy {
    pub async fn start(allowlist: Allowlist) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let allowlist = Arc::new(RwLock::new(allowlist));
        let address_policy = Arc::new(RwLock::new(AddressPolicy::Strict));
        let on_blocked = Arc::new(RwLock::new(None));
        let task = spawn_accept_task(listener, allowlist.clone(), address_policy.clone(), on_blocked.clone());
        Ok(Self { local_addr, accept_task: task, address_policy, on_blocked })
    }

    pub fn local_addr(&self) -> SocketAddr { self.local_addr }

    pub fn with_address_policy(self, policy: AddressPolicy) -> Self {
        *self.address_policy.write().unwrap() = policy;
        self
    }

    pub fn on_blocked(self, hook: Arc<dyn Fn(&str, u16) + Send + Sync>) -> Self {
        *self.on_blocked.write().unwrap() = Some(hook);
        self
    }
}

fn spawn_accept_task(
    listener: TcpListener,
    allowlist: Arc<RwLock<Allowlist>>,
    address_policy: Arc<RwLock<AddressPolicy>>,
    on_blocked: Arc<RwLock<Option<Arc<dyn Fn(&str, u16) + Send + Sync>>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let allowlist = allowlist.clone();
            let address_policy = address_policy.clone();
            let on_blocked = on_blocked.clone();
            tokio::spawn(async move {
                let allowlist = allowlist.read().unwrap().clone();
                let address_policy = *address_policy.read().unwrap();
                let on_blocked = on_blocked.read().unwrap().clone();
                handle_connection(stream, allowlist, address_policy, on_blocked).await;
            });
        }
    })
}

impl Drop for EgressProxy {
    fn drop(&mut self) { self.accept_task.abort(); }
}

async fn handle_connection(
    mut client: TcpStream,
    allowlist: Allowlist,
    address_policy: AddressPolicy,
    on_blocked: Option<Arc<dyn Fn(&str, u16) + Send + Sync>>,
) {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while head.len() < 16 * 1024 {
        match client.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => head.push(byte[0]),
        }
        if head.ends_with(b"\r\n\r\n") { break; }
    }
    if !head.ends_with(b"\r\n\r\n") { return; }
    let first_line = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_string();
    let parts: Vec<_> = first_line.split_whitespace().collect();
    if parts.len() < 2 { return; }
    let is_connect = parts[0].eq_ignore_ascii_case("CONNECT");
    let parsed = if is_connect {
        parse_authority(parts[1])
    } else if parts[0].eq_ignore_ascii_case("GET") {
        parse_absolute_url(parts[1])
    } else {
        None
    };
    let Some((host, port)) = parsed else {
        let _ = write_forbidden(&mut client, "invalid host").await;
        return;
    };
    if !allowlist.decide(&host, port) {
        if let Some(hook) = on_blocked { hook(&host, port); }
        let _ = write_forbidden(&mut client, &host).await;
        return;
    }
    let addresses = match lookup_host((host.as_str(), port)).await {
        Ok(addresses) => addresses.filter(|addr| !address_policy.denies(addr.ip())).collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };
    let Some(address) = addresses.first() else {
        if let Some(hook) = on_blocked { hook(&host, port); }
        let _ = write_forbidden(&mut client, &host).await;
        return;
    };
    let Ok(mut remote) = TcpStream::connect(address).await else {
        let _ = write_forbidden(&mut client, &host).await;
        return;
    };
    if is_connect {
        if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() { return; }
    } else if remote.write_all(&head).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let url = Url::parse(&format!("http://{authority}/")).ok()?;
    let host = normalize_host(url.host_str()?)?;
    Some((host, url.port().unwrap_or(80)))
}

fn parse_absolute_url(target: &str) -> Option<(String, u16)> {
    let url = Url::parse(target).ok()?;
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() { return None; }
    let host = normalize_host(url.host_str()?)?;
    Some((host, url.port().unwrap_or(80)))
}

async fn write_forbidden(stream: &mut TcpStream, host: &str) -> std::io::Result<()> {
    let body = format!("Blocked host: {host}\n");
    stream.write_all(format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    ).as_bytes()).await
}
